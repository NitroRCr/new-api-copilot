package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"new-api-copilot/internal/balance"
	"new-api-copilot/internal/config"
	"new-api-copilot/internal/db"
	"new-api-copilot/internal/monitor"
	"new-api-copilot/internal/newapi"
	"new-api-copilot/internal/notify"
	"new-api-copilot/internal/risk"
	"new-api-copilot/internal/settings"
)

const (
	sessionCookieName = "copilot_session"
	maxJSONBodyBytes  = 1 << 20 // 1 MiB
)

type Server struct {
	cfg           *config.Config
	sessionSecret string
	credHash      string
	store         *db.Store
	sm            *settings.Manager
	api           *newapi.Client
	risk          *risk.Service
	monitor       *monitor.Service
	balance       *balance.Service
	notify        *notify.Service
	loginLimiter  *loginRateLimiter
	revokedMu     sync.RWMutex
	revokedJTIs   map[string]int64
	mux           *http.ServeMux
}

func New(
	cfg *config.Config,
	sessionSecret string,
	store *db.Store,
	sm *settings.Manager,
	api *newapi.Client,
	r *risk.Service,
	m *monitor.Service,
	b *balance.Service,
	n *notify.Service,
) *Server {
	credSum := sha256.Sum256([]byte(cfg.AdminUser + "\x00" + cfg.AdminPassword))
	s := &Server{
		cfg:           cfg,
		sessionSecret: sessionSecret,
		credHash:      hex.EncodeToString(credSum[:8]),
		store:         store,
		sm:            sm,
		api:           api,
		risk:          r,
		monitor:       m,
		balance:       b,
		notify:        n,
		loginLimiter:  newLoginRateLimiter(10, 5*time.Minute),
		revokedJTIs:   make(map[string]int64),
		mux:           http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) registerRoutes() {
	// Public auth & health
	s.mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	s.mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/auth/logout", s.handleLogout)
	s.mux.HandleFunc("GET /api/auth/me", s.handleMe)

	// Protected APIs
	s.mux.Handle("GET /api/overview", s.auth(s.handleOverview))

	s.mux.Handle("GET /api/risk/cases", s.auth(s.handleListRiskCases))
	s.mux.Handle("POST /api/risk/scan", s.auth(s.handleTriggerRiskScan))
	s.mux.Handle("POST /api/risk/sync-disabled", s.auth(s.handleSyncDisabledUsers))
	s.mux.Handle("GET /api/risk/baseline", s.auth(s.handleGetRiskBaseline))
	s.mux.Handle("POST /api/risk/baseline", s.auth(s.handleUpdateRiskBaseline))
	s.mux.Handle("POST /api/risk/cases/{id}/action", s.auth(s.handleRiskAction))
	s.mux.Handle("POST /api/risk/cases/{id}/reevaluate", s.auth(s.handleRiskReevaluate))

	s.mux.Handle("GET /api/monitor/snapshots", s.auth(s.handleListMonitorSnapshots))
	s.mux.Handle("POST /api/monitor/check", s.auth(s.handleTriggerMonitorCheck))

	s.mux.Handle("GET /api/balance/channels", s.auth(s.handleListChannelBalances))
	s.mux.Handle("POST /api/balance/check", s.auth(s.handleTriggerBalanceCheck))
	s.mux.Handle("PUT /api/balance/channels/{id}", s.auth(s.handleUpdateChannelConfig))

	s.mux.Handle("GET /api/alerts", s.auth(s.handleListAlerts))
	s.mux.Handle("POST /api/alerts/{id}/resolve", s.auth(s.handleResolveAlert))
	s.mux.Handle("GET /api/audit", s.auth(s.handleListAudit))

	s.mux.Handle("GET /api/settings", s.auth(s.handleGetSettings))
	s.mux.Handle("PUT /api/settings", s.auth(s.handleUpdateSettings))
	s.mux.Handle("POST /api/settings/test-smtp", s.auth(s.handleTestSMTP))
	s.mux.Handle("POST /api/settings/test-newapi", s.auth(s.handleTestNewAPI))

	// Static SPA frontend
	s.mux.Handle("/", s.spaHandler())
}

// --- Auth ---

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.loginLimiter.ConsumeAttempt(ip) {
		writeErr(w, http.StatusTooManyRequests, "登录尝试过于频繁，请稍后再试")
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	userOK := subtle.ConstantTimeCompare([]byte(req.Username), []byte(s.cfg.AdminUser)) == 1
	passOK := subtle.ConstantTimeCompare([]byte(req.Password), []byte(s.cfg.AdminPassword)) == 1
	if !userOK || !passOK {
		writeErr(w, http.StatusUnauthorized, "用户名或密码错误")
		return
	}
	s.loginLimiter.Reset(ip)

	exp := time.Now().Add(7 * 24 * time.Hour).Unix()
	token := s.signSession(req.Username, exp)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   7 * 86400,
	})
	writeJSON(w, http.StatusOK, map[string]any{"username": req.Username})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if jti, exp, ok := s.parseSessionJTI(r); ok {
		s.revokeJTI(jti, exp)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	user, ok := s.verifyRequest(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"username": user})
}

func (s *Server) auth(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := s.verifyRequest(r); !ok {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next(w, r)
	})
}

func (s *Server) signSession(username string, exp int64) string {
	var jtiBuf [12]byte
	_, _ = rand.Read(jtiBuf[:])
	jti := hex.EncodeToString(jtiBuf[:])
	payload := fmt.Sprintf("%s:%d:%s:%s", username, exp, s.credHash, jti)
	mac := hmac.New(sha256.New, []byte(s.sessionSecret))
	mac.Write([]byte(payload))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + sig
}

func (s *Server) parseSession(r *http.Request) (user string, exp int64, credHash string, jti string, ok bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return "", 0, "", "", false
	}
	parts := strings.SplitN(c.Value, ".", 2)
	if len(parts) != 2 {
		return "", 0, "", "", false
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", 0, "", "", false
	}
	mac := hmac.New(sha256.New, []byte(s.sessionSecret))
	mac.Write(payloadBytes)
	expected := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(parts[1]), []byte(expected)) != 1 {
		return "", 0, "", "", false
	}
	fields := strings.SplitN(string(payloadBytes), ":", 4)
	if len(fields) != 4 {
		return "", 0, "", "", false
	}
	exp, err = strconv.ParseInt(fields[1], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return "", 0, "", "", false
	}
	return fields[0], exp, fields[2], fields[3], true
}

func (s *Server) parseSessionJTI(r *http.Request) (string, int64, bool) {
	_, exp, _, jti, ok := s.parseSession(r)
	return jti, exp, ok
}

func (s *Server) revokeJTI(jti string, exp int64) {
	now := time.Now().Unix()
	s.revokedMu.Lock()
	defer s.revokedMu.Unlock()
	for k, e := range s.revokedJTIs {
		if e < now {
			delete(s.revokedJTIs, k)
		}
	}
	s.revokedJTIs[jti] = exp
}

func (s *Server) verifyRequest(r *http.Request) (string, bool) {
	user, _, credHash, jti, ok := s.parseSession(r)
	if !ok {
		return "", false
	}
	// Invalidate sessions automatically if admin credentials were rotated.
	if subtle.ConstantTimeCompare([]byte(credHash), []byte(s.credHash)) != 1 {
		return "", false
	}
	s.revokedMu.RLock()
	_, revoked := s.revokedJTIs[jti]
	s.revokedMu.RUnlock()
	if revoked {
		return "", false
	}
	return user, true
}

// --- Overview ---

func (s *Server) handleOverview(w http.ResponseWriter, _ *http.Request) {
	var reviewCount, actedCount, openAlerts int
	_ = s.store.DB.QueryRow(`SELECT COUNT(*) FROM risk_cases WHERE status = 'review'`).Scan(&reviewCount)
	_ = s.store.DB.QueryRow(`SELECT COUNT(*) FROM risk_cases WHERE status = 'acted'`).Scan(&actedCount)
	_ = s.store.DB.QueryRow(`SELECT COUNT(*) FROM alerts WHERE status = 'open'`).Scan(&openAlerts)

	latestSnap := s.queryLatestMonitorSnapshot()
	windowSummary := s.monitor.GetWindowSummary()
	channels, err := s.balance.ListSummaries()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	lowChannels := 0
	for _, ch := range channels {
		if ch.Status == "warning" || ch.Status == "critical" {
			lowChannels++
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"configured":        s.api.Configured(),
		"dry_run":           s.sm.Get().Risk.DryRun,
		"risk_review_count": reviewCount,
		"risk_acted_count":  actedCount,
		"open_alerts":       openAlerts,
		"low_channels":      lowChannels,
		"total_channels":    len(channels),
		"latest_monitor":    latestSnap,
		"window_monitor":    windowSummary,
		"channels":          channels,
	})
}

// --- Risk ---

func (s *Server) handleListRiskCases(w http.ResponseWriter, r *http.Request) {
	statusFilter := r.URL.Query().Get("status")
	q := `SELECT user_id, username, display_name, email, normalized_email, github_id, user_created_at,
		quota_before, used_quota, request_count, phase, rule_score, risk_score, confidence,
		verdict, status, action_taken, dry_run, reasons_json, features_json, relations_json,
		llm_raw, llm_status, llm_error, whitelisted, reverted, evaluated_at, updated_at
		FROM risk_cases`
	var args []any
	if statusFilter != "" && statusFilter != "all" {
		q += ` WHERE status = ?`
		args = append(args, statusFilter)
	}
	q += ` ORDER BY updated_at DESC LIMIT 200`

	rows, err := s.store.DB.Query(q, args...)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer rows.Close()

	items := make([]map[string]any, 0)
	for rows.Next() {
		var (
			userID, quotaBefore, usedQuota, reqCount, phase, ruleScore, riskScore int
			dryRun, whitelisted, reverted                                         int
			userCreatedAt, evaluatedAt, updatedAt                                 int64
			confidence                                                            float64
			username, displayName, email, normEmail, githubID                     string
			verdict, status, actionTaken, reasonsJSON, featuresJSON, relJSON      string
			llmRaw, llmStatus, llmError                                           string
		)
		if err := rows.Scan(
			&userID, &username, &displayName, &email, &normEmail, &githubID, &userCreatedAt,
			&quotaBefore, &usedQuota, &reqCount, &phase, &ruleScore, &riskScore, &confidence,
			&verdict, &status, &actionTaken, &dryRun, &reasonsJSON, &featuresJSON, &relJSON,
			&llmRaw, &llmStatus, &llmError, &whitelisted, &reverted, &evaluatedAt, &updatedAt,
		); err != nil {
			continue
		}
		if llmStatus == "" {
			if llmRaw != "" {
				llmStatus = "ok"
			} else {
				llmStatus = "unknown"
			}
		}
		llmRawPreview := ""
		if llmStatus == "failed" && llmRaw != "" {
			if len(llmRaw) > 2048 {
				llmRawPreview = llmRaw[:2048] + "..."
			} else {
				llmRawPreview = llmRaw
			}
		}
		var reasons []string
		var features, relations map[string]any
		_ = json.Unmarshal([]byte(reasonsJSON), &reasons)
		_ = json.Unmarshal([]byte(featuresJSON), &features)
		_ = json.Unmarshal([]byte(relJSON), &relations)

		items = append(items, map[string]any{
			"user_id":          userID,
			"username":         username,
			"display_name":     displayName,
			"email":            email,
			"normalized_email": normEmail,
			"github_id":        githubID,
			"user_created_at":  userCreatedAt,
			"quota_before":     quotaBefore,
			"used_quota":       usedQuota,
			"request_count":    reqCount,
			"phase":            phase,
			"rule_score":       ruleScore,
			"risk_score":       riskScore,
			"confidence":       confidence,
			"verdict":          verdict,
			"status":           status,
			"action_taken":     actionTaken,
			"dry_run":          dryRun == 1,
			"reasons":          reasons,
			"features":         features,
			"relations":        relations,
			"llm_raw":          llmRawPreview,
			"llm_status":       llmStatus,
			"llm_error":        llmError,
			"whitelisted":      whitelisted == 1,
			"reverted":         reverted == 1,
			"evaluated_at":     evaluatedAt,
			"updated_at":       updatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleTriggerRiskScan(w http.ResponseWriter, r *http.Request) {
	n, err := s.risk.ScanOnce(r.Context())
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"evaluated": n})
}

func (s *Server) handleSyncDisabledUsers(w http.ResponseWriter, r *http.Request) {
	var req struct {
		StartPage int `json:"start_page"`
	}
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	res, err := s.risk.SyncDisabledUsers(r.Context(), req.StartPage)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	actor, _ := s.verifyRequest(r)
	s.store.RecordAudit("admin:"+actor, "sync_disabled_users", "risk",
		fmt.Sprintf("synced=%d scanned=%d failed=%d truncated=%v next_page=%d", res.Synced, res.Scanned, res.Failed, res.Truncated, res.NextPage))
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleGetRiskBaseline(w http.ResponseWriter, _ *http.Request) {
	id, initialized, err := s.risk.GetBaselineUserID()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"only_new_users":   s.sm.Get().Risk.OnlyNewUsers,
		"baseline_user_id": id,
		"initialized":      initialized,
	})
}

func (s *Server) handleUpdateRiskBaseline(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode           string `json:"mode"` // latest | set
		BaselineUserID *int   `json:"baseline_user_id"`
	}
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	actor, _ := s.verifyRequest(r)
	var newID int
	var err error
	switch req.Mode {
	case "", "latest":
		newID, err = s.risk.ResetBaselineToLatest(r.Context())
	case "set":
		if req.BaselineUserID == nil {
			writeErr(w, http.StatusBadRequest, "baseline_user_id is required when mode is 'set'")
			return
		}
		newID = *req.BaselineUserID
		err = s.risk.SetBaselineUserID(newID)
	default:
		writeErr(w, http.StatusBadRequest, "mode must be 'latest' or 'set'")
		return
	}
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	s.store.RecordAudit("admin:"+actor, "update_risk_baseline", "risk", fmt.Sprintf("baseline_user_id=%d", newID))
	writeJSON(w, http.StatusOK, map[string]any{
		"only_new_users":   s.sm.Get().Risk.OnlyNewUsers,
		"baseline_user_id": newID,
		"initialized":      true,
	})
}

func (s *Server) handleRiskAction(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid user id")
		return
	}
	var req struct {
		Action string `json:"action"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	actor, _ := s.verifyRequest(r)
	if err := s.risk.ManualAction(r.Context(), id, req.Action, "admin:"+actor); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleRiskReevaluate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid user id")
		return
	}
	if err := s.risk.EvaluateUserByID(r.Context(), id); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Monitor ---

func (s *Server) handleListMonitorSnapshots(w http.ResponseWriter, r *http.Request) {
	limit := 60
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	rows, err := s.store.DB.Query(`
		SELECT id, checked_at, gateway_ok, total_requests, failed_requests, fallback_requests,
			stalled_requests, error_rate, p95_frt_ms, cpu_percent, mem_percent,
			disk_percent, goroutines, detail_json
		FROM monitor_snapshots ORDER BY checked_at DESC LIMIT ?`, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer rows.Close()

	items := make([]monitor.Snapshot, 0)
	for rows.Next() {
		var snap monitor.Snapshot
		var gw int
		var detailJSON string
		if err := rows.Scan(
			&snap.ID, &snap.CheckedAt, &gw, &snap.TotalRequests, &snap.FailedRequests,
			&snap.FallbackRequests, &snap.StalledRequests, &snap.ErrorRate, &snap.P95FRTMs,
			&snap.CPUPercent, &snap.MemPercent, &snap.DiskPercent, &snap.Goroutines, &detailJSON,
		); err != nil {
			continue
		}
		snap.GatewayOK = gw == 1
		_ = json.Unmarshal([]byte(detailJSON), &snap.Detail)
		items = append(items, snap)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":  items,
		"window": s.monitor.GetWindowSummary(),
	})
}

func (s *Server) handleTriggerMonitorCheck(w http.ResponseWriter, r *http.Request) {
	snap, err := s.monitor.CheckOnce(r.Context())
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) queryLatestMonitorSnapshot() *monitor.Snapshot {
	var snap monitor.Snapshot
	var gw int
	var detailJSON string
	err := s.store.DB.QueryRow(`
		SELECT id, checked_at, gateway_ok, total_requests, failed_requests, fallback_requests,
			stalled_requests, error_rate, p95_frt_ms, cpu_percent, mem_percent,
			disk_percent, goroutines, detail_json
		FROM monitor_snapshots ORDER BY checked_at DESC LIMIT 1`).Scan(
		&snap.ID, &snap.CheckedAt, &gw, &snap.TotalRequests, &snap.FailedRequests,
		&snap.FallbackRequests, &snap.StalledRequests, &snap.ErrorRate, &snap.P95FRTMs,
		&snap.CPUPercent, &snap.MemPercent, &snap.DiskPercent, &snap.Goroutines, &detailJSON,
	)
	if err != nil {
		return nil
	}
	snap.GatewayOK = gw == 1
	_ = json.Unmarshal([]byte(detailJSON), &snap.Detail)
	return &snap
}

// --- Balance ---

func (s *Server) handleListChannelBalances(w http.ResponseWriter, _ *http.Request) {
	items, err := s.balance.ListSummaries()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleTriggerBalanceCheck(w http.ResponseWriter, r *http.Request) {
	n, err := s.balance.CheckOnce(r.Context())
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"checked": n})
}

func (s *Server) handleUpdateChannelConfig(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid channel id")
		return
	}
	var cfg balance.ChannelConfig
	if err := decodeJSON(w, r, &cfg); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	cfg.ChannelID = id
	if err := s.balance.UpdateChannelConfig(cfg); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Alerts & Audit ---

func (s *Server) handleListAlerts(w http.ResponseWriter, _ *http.Request) {
	rows, err := s.store.DB.Query(`
		SELECT id, category, dedup_key, severity, title, body, status, notified, created_at, resolved_at
		FROM alerts ORDER BY created_at DESC LIMIT 100`)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer rows.Close()

	items := make([]map[string]any, 0)
	for rows.Next() {
		var id, createdAt, resolvedAt int64
		var notified int
		var category, dedupKey, severity, title, body, status string
		if rows.Scan(&id, &category, &dedupKey, &severity, &title, &body, &status, &notified, &createdAt, &resolvedAt) == nil {
			items = append(items, map[string]any{
				"id":          id,
				"category":    category,
				"dedup_key":   dedupKey,
				"severity":    severity,
				"title":       title,
				"body":        body,
				"status":      status,
				"notified":    notified == 1,
				"created_at":  createdAt,
				"resolved_at": resolvedAt,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleResolveAlert(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid alert id")
		return
	}
	_, err = s.store.DB.Exec(`UPDATE alerts SET status='resolved', resolved_at=? WHERE id=?`, time.Now().Unix(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListAudit(w http.ResponseWriter, _ *http.Request) {
	rows, err := s.store.DB.Query(`SELECT id, actor, action, target, detail, created_at FROM audit_events ORDER BY created_at DESC LIMIT 100`)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer rows.Close()

	items := make([]map[string]any, 0)
	for rows.Next() {
		var id, createdAt int64
		var actor, action, target, detail string
		if rows.Scan(&id, &actor, &action, &target, &detail, &createdAt) == nil {
			items = append(items, map[string]any{
				"id": id, "actor": actor, "action": action, "target": target, "detail": detail, "created_at": createdAt,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// --- Settings ---

func (s *Server) handleGetSettings(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.sm.Get())
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	// Start from current settings so partial/omitted fields never silently zero out safety controls.
	next := s.sm.Get()
	if err := decodeJSON(w, r, &next); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid settings payload")
		return
	}
	if err := s.sm.Update(next); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	actor, _ := s.verifyRequest(r)
	s.store.RecordAudit("admin:"+actor, "update_settings", "settings", "updated application settings")
	writeJSON(w, http.StatusOK, s.sm.Get())
}

// handleTestSMTP tests the submitted SMTP config directly without mutating persisted settings.
func (s *Server) handleTestSMTP(w http.ResponseWriter, r *http.Request) {
	cfg := s.sm.Get().SMTP
	if err := decodeOptionalJSON(w, r, &cfg); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid smtp config")
		return
	}
	if strings.TrimSpace(cfg.Host) == "" || cfg.Port <= 0 || cfg.Port > 65535 ||
		strings.TrimSpace(cfg.From) == "" || strings.TrimSpace(cfg.To) == "" {
		writeErr(w, http.StatusBadRequest, "smtp host, port, from, and to are required")
		return
	}
	if err := notify.SendEmailWithConfig(
		r.Context(),
		cfg,
		"[TEST] new-api-copilot SMTP 测试邮件",
		fmt.Sprintf("这是一封来自 new-api-copilot 的测试邮件。\n发送时间：%s", time.Now().Format(time.RFC3339)),
	); err != nil {
		log.Printf("[server] test-smtp failed: %v", err)
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleTestNewAPI tests the submitted new-api config directly and reports capability coverage.
func (s *Server) handleTestNewAPI(w http.ResponseWriter, r *http.Request) {
	cfg := s.sm.Get().NewAPI
	if err := decodeOptionalJSON(w, r, &cfg); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid new_api config")
		return
	}
	client := newapi.NewPinnedClient(cfg)
	if err := client.PingStatus(r.Context()); err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "Ping /api/status 失败: "+err.Error())
		return
	}
	page, err := client.ListUsers(r.Context(), 1, 1, "id", "desc")
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, "鉴权访问 /api/user/ 失败: "+err.Error())
		return
	}
	// Probe optional/job-required capabilities so operators see missing scopes immediately.
	caps := map[string]bool{
		"log_read":     false,
		"audit_read":   false,
		"channel_read": false,
		"ops_read":     false, // Requires Root role + ops:read in new-api
	}
	if _, err := client.ListLogs(r.Context(), newapi.LogQuery{Page: 1, PageSize: 1}); err == nil {
		caps["log_read"] = true
	}
	if _, err := client.ListAuditLogs(r.Context(), "", 1, 1); err == nil {
		caps["audit_read"] = true
	}
	if _, err := client.ListChannels(r.Context(), 1, 1); err == nil {
		caps["channel_read"] = true
	}
	if _, err := client.GetPerformanceStats(r.Context()); err == nil {
		caps["ops_read"] = true
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"total_users":  page.Total,
		"ops_read":     caps["ops_read"],
		"capabilities": caps,
	})
}

// --- SPA static serving ---

func (s *Server) spaHandler() http.Handler {
	distDir := s.cfg.WebDistDir
	fileServer := http.FileServer(http.Dir(distDir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeErr(w, http.StatusNotFound, "not found")
			return
		}
		target := filepath.Join(distDir, filepath.Clean(r.URL.Path))
		if info, err := os.Stat(target); err == nil && !info.IsDir() {
			fileServer.ServeHTTP(w, r)
			return
		}
		indexPath := filepath.Join(distDir, "index.html")
		if _, err := os.Stat(indexPath); err == nil {
			http.ServeFile(w, r, indexPath)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("new-api-copilot API is running. Build web/dist to serve the WebUI."))
	})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	return json.NewDecoder(r.Body).Decode(dst)
}

func decodeOptionalJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	err := json.NewDecoder(r.Body).Decode(dst)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

type loginRateLimiter struct {
	mu       sync.Mutex
	maxFails int
	window   time.Duration
	attempts map[string][]time.Time
}

func newLoginRateLimiter(maxFails int, window time.Duration) *loginRateLimiter {
	return &loginRateLimiter{
		maxFails: maxFails,
		window:   window,
		attempts: make(map[string][]time.Time),
	}
}

func (l *loginRateLimiter) ConsumeAttempt(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-l.window)

	// Periodically evict expired IP buckets to bound memory.
	if len(l.attempts) > 1000 {
		for k, list := range l.attempts {
			if len(list) == 0 || !list[len(list)-1].After(cutoff) {
				delete(l.attempts, k)
			}
		}
	}

	ts := l.attempts[ip]
	kept := ts[:0]
	for _, t := range ts {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= l.maxFails {
		l.attempts[ip] = kept
		return false
	}
	l.attempts[ip] = append(kept, now)
	return true
}

func (l *loginRateLimiter) Reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.attempts, ip)
}
