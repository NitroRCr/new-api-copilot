package risk

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"new-api-copilot/internal/db"
	"new-api-copilot/internal/llm"
	"new-api-copilot/internal/newapi"
	"new-api-copilot/internal/notify"
	"new-api-copilot/internal/settings"
)

type Service struct {
	store  *db.Store
	sm     *settings.Manager
	api    *newapi.Client
	llm    *llm.Client
	notify *notify.Service
}

func NewService(store *db.Store, sm *settings.Manager, api *newapi.Client, llmClient *llm.Client, notifier *notify.Service) *Service {
	return &Service{store: store, sm: sm, api: api, llm: llmClient, notify: notifier}
}

type llmVerdict struct {
	RiskScore  int      `json:"risk_score"`
	Verdict    string   `json:"verdict"` // clean | suspicious | abuse
	Confidence float64  `json:"confidence"`
	Reasons    []string `json:"reasons"`
}

func (s *Service) ScanOnce(ctx context.Context) (int, error) {
	cfg := s.sm.Get().Risk
	if !cfg.Enabled || !s.api.Configured() {
		return 0, nil
	}

	page, err := s.api.ListUsers(ctx, 1, 50, "id", "desc")
	if err != nil {
		return 0, fmt.Errorf("list users: %w", err)
	}

	// Fetch recent topups once per scan to quickly identify paid users.
	paidUsers, err := s.fetchPaidUsers(ctx)
	if err != nil {
		return 0, fmt.Errorf("fetch paid users: %w", err)
	}

	now := time.Now().Unix()
	maxAgeSec := int64(cfg.MaxUserAgeDays) * 86400
	processed := 0

	for _, u := range page.Items {
		if u.Role >= 10 { // Admin or Root
			continue
		}
		if maxAgeSec > 0 && u.CreatedAt > 0 && now-u.CreatedAt > maxAgeSec {
			continue
		}

		existingPhase, whitelisted, status, err := s.getCaseMeta(u.ID)
		if err != nil {
			return processed, err
		}
		if whitelisted || status == "acted" || status == "dismissed" {
			continue
		}

		// Phase 1: never evaluated. Phase 2: evaluated once with 0 requests, now has activity.
		targetPhase := 1
		if existingPhase >= 1 {
			if existingPhase == 1 && u.RequestCount > 0 {
				targetPhase = 2
			} else {
				continue
			}
		}

		if err := s.evaluateUser(ctx, u, targetPhase, paidUsers); err != nil {
			log.Printf("[risk] evaluate user %d (%s) failed: %v", u.ID, u.Username, err)
			continue
		}
		processed++
	}
	return processed, nil
}

func (s *Service) EvaluateUserByID(ctx context.Context, userID int) error {
	u, err := s.api.GetUser(ctx, userID)
	if err != nil {
		return err
	}
	paidUsers, err := s.fetchPaidUsers(ctx)
	if err != nil {
		return err
	}
	return s.evaluateUser(ctx, u, 2, paidUsers)
}

func (s *Service) evaluateUser(ctx context.Context, u newapi.User, phase int, paidUsers map[int]bool) error {
	cfg := s.sm.Get().Risk

	audits, err := s.api.ListAuditLogs(ctx, u.Username, 1, 30)
	if err != nil {
		audits.Items = nil
	}
	logs, err := s.api.ListLogs(ctx, newapi.LogQuery{Username: u.Username, Page: 1, PageSize: 30})
	if err != nil {
		logs.Items = nil
	}

	features := ExtractFeatures(ctx, s.store, u, audits.Items, logs.Items, cfg.GitHubAPIToken, cfg.UseGitHubAPI)
	s.indexFeatures(u.ID, features)
	relations := s.findRelations(u.ID, features)
	ruleScore := ScoreRules(&features, relations)

	verdict := llmVerdict{
		RiskScore:  ruleScore,
		Verdict:    "clean",
		Confidence: 0.6,
		Reasons:    features.RuleSignals,
	}
	llmRaw := ""

	if ruleScore >= cfg.RuleThreshold && s.llm.Configured() {
		v, raw, err := s.judgeWithLLM(ctx, u, features, relations, ruleScore)
		if err != nil {
			log.Printf("[risk] llm judge failed for user %d: %v (falling back to rule score)", u.ID, err)
			if ruleScore >= cfg.SuspiciousThreshold {
				verdict.Verdict = "suspicious"
			}
		} else {
			verdict = v
			llmRaw = raw
		}
	} else if ruleScore >= cfg.SuspiciousThreshold {
		verdict.Verdict = "suspicious"
	}

	status := "clean"
	actionTaken := "none"
	dryRunFlag := 0
	if cfg.DryRun {
		dryRunFlag = 1
	}

	if verdict.Verdict == "abuse" && verdict.RiskScore >= cfg.AutoActionThreshold && verdict.Confidence >= cfg.AutoActionMinConfidence {
		if cfg.DryRun {
			status = "review"
			actionTaken = "dry_run_zero_quota"
		} else {
			if ok, blockReason := s.checkHardGuardrails(ctx, u, paidUsers); !ok {
				status = "review"
				actionTaken = "blocked:" + blockReason
			} else if s.circuitBreakerTripped(cfg.CircuitBreakerMax10m) {
				status = "review"
				actionTaken = "blocked:circuit_breaker"
				_, _, _ = s.notify.Emit(notify.AlertInput{
					Category: "risk",
					DedupKey: "risk_circuit_breaker",
					Severity: "critical",
					Title:    "风控自动处置触发熔断",
					Body:     fmt.Sprintf("过去 10 分钟内自动清零余额的账号数已达到上限 (%d)，已暂停自动处置，请立即检查 WebUI。", cfg.CircuitBreakerMax10m),
				})
			} else {
				if err := s.executeZeroQuota(ctx, u, verdict.Reasons, cfg.UpdateRemark); err != nil {
					status = "review"
					actionTaken = "error:" + err.Error()
				} else {
					status = "acted"
					actionTaken = "zero_quota"
					s.store.RecordAudit("system:risk", "auto_zero_quota", fmt.Sprintf("user:%d", u.ID),
						fmt.Sprintf("username=%s score=%d confidence=%.2f", u.Username, verdict.RiskScore, verdict.Confidence))
				}
			}
		}
	} else if verdict.Verdict == "suspicious" || verdict.RiskScore >= cfg.SuspiciousThreshold {
		status = "review"
	}

	now := time.Now().Unix()
	reasonsJSON, _ := json.Marshal(verdict.Reasons)
	featuresJSON, _ := json.Marshal(features)
	relationsJSON, _ := json.Marshal(relations)

	_, err = s.store.DB.Exec(`
		INSERT INTO risk_cases(
			user_id, username, display_name, email, normalized_email, github_id, user_created_at,
			quota_before, used_quota, request_count, phase, rule_score, risk_score, confidence,
			verdict, status, action_taken, dry_run, reasons_json, features_json, relations_json,
			llm_raw, evaluated_at, updated_at
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(user_id) DO UPDATE SET
			username=excluded.username, display_name=excluded.display_name, email=excluded.email,
			normalized_email=excluded.normalized_email, github_id=excluded.github_id,
			quota_before=CASE WHEN risk_cases.status='acted' THEN risk_cases.quota_before ELSE excluded.quota_before END,
			used_quota=excluded.used_quota, request_count=excluded.request_count, phase=excluded.phase,
			rule_score=excluded.rule_score, risk_score=excluded.risk_score, confidence=excluded.confidence,
			verdict=excluded.verdict, status=excluded.status, action_taken=excluded.action_taken,
			dry_run=excluded.dry_run, reasons_json=excluded.reasons_json, features_json=excluded.features_json,
			relations_json=excluded.relations_json, llm_raw=excluded.llm_raw,
			evaluated_at=excluded.evaluated_at, updated_at=excluded.updated_at`,
		u.ID, u.Username, u.DisplayName, u.Email, features.NormalizedEmail, u.GitHubID, u.CreatedAt,
		u.Quota, u.UsedQuota, u.RequestCount, phase, ruleScore, verdict.RiskScore, verdict.Confidence,
		verdict.Verdict, status, actionTaken, dryRunFlag, string(reasonsJSON), string(featuresJSON), string(relationsJSON),
		llmRaw, now, now,
	)
	return err
}

func (s *Service) judgeWithLLM(ctx context.Context, u newapi.User, f Features, rel Relations, ruleScore int) (llmVerdict, string, error) {
	sysPrompt := `You are a fraud & abuse analyst for an AI API gateway (new-api) that grants $0.5 free signup credit.
Evaluate whether this account is a multi-account credit abuser (薅羊毛/小号刷免费额度).
Be conservative: never mark a normal user as "abuse" without strong multi-signal evidence.
Respond ONLY with valid JSON:
{"risk_score": 0-100, "verdict": "clean"|"suspicious"|"abuse", "confidence": 0.0-1.0, "reasons": ["concise Chinese reason 1", ...]}`

	payload := map[string]any{
		"user": map[string]any{
			"id":            u.ID,
			"username":      u.Username,
			"display_name":  u.DisplayName,
			"email":         u.Email,
			"github_id":     u.GitHubID,
			"quota":         u.Quota,
			"used_quota":    u.UsedQuota,
			"request_count": u.RequestCount,
			"created_at":    time.Unix(u.CreatedAt, 0).UTC().Format(time.RFC3339),
		},
		"rule_score": ruleScore,
		"features":   f,
		"relations":  rel,
	}
	userPromptBytes, _ := json.Marshal(payload)

	raw, err := s.llm.Complete(ctx, sysPrompt, string(userPromptBytes), true)
	if err != nil {
		return llmVerdict{}, "", err
	}

	cleaned := strings.TrimSpace(raw)
	cleaned = strings.TrimPrefix(cleaned, "```json")
	cleaned = strings.TrimPrefix(cleaned, "```")
	cleaned = strings.TrimSuffix(cleaned, "```")
	cleaned = strings.TrimSpace(cleaned)

	var v llmVerdict
	if err := json.Unmarshal([]byte(cleaned), &v); err != nil {
		return llmVerdict{}, raw, fmt.Errorf("parse llm verdict json: %w", err)
	}
	if v.Verdict != "clean" && v.Verdict != "suspicious" && v.Verdict != "abuse" {
		return llmVerdict{}, raw, fmt.Errorf("invalid llm verdict: %q", v.Verdict)
	}
	return v, raw, nil
}

// checkHardGuardrails enforces non-negotiable programmatic safety boundaries.
func (s *Service) checkHardGuardrails(ctx context.Context, u newapi.User, paidUsers map[int]bool) (bool, string) {
	if u.Role >= 10 {
		return false, "admin_role"
	}
	if paidUsers[u.ID] {
		return false, "has_topup_record"
	}

	cfg := s.sm.Get().Risk
	if cfg.InitialGiftQuota > 0 && u.Quota+u.UsedQuota > int(float64(cfg.InitialGiftQuota)*1.2) {
		return false, "quota_exceeds_gift"
	}

	// Double-check user's topup logs directly before taking action.
	topupLogs, err := s.api.ListLogs(ctx, newapi.LogQuery{
		Type:     newapi.LogTypeTopup,
		Username: u.Username,
		Page:     1,
		PageSize: 10,
	})
	if err != nil {
		return false, "topup_log_check_failed"
	}
	for _, l := range topupLogs.Items {
		if l.Quota > 0 {
			return false, "has_positive_topup_log"
		}
	}
	return true, ""
}

func (s *Service) executeZeroQuota(ctx context.Context, u newapi.User, reasons []string, updateRemark bool) error {
	if err := s.api.AdjustUserQuota(ctx, u.ID, "override", 0); err != nil {
		return err
	}
	if updateRemark {
		summary := strings.Join(reasons, "; ")
		if len(summary) > 180 {
			summary = summary[:180]
		}
		remark := fmt.Sprintf("[copilot-risk] %s", summary)
		if u.Remark != "" && !strings.Contains(u.Remark, "[copilot-risk]") {
			remark = u.Remark + " | " + remark
		}
		_ = s.api.UpdateUserRemark(ctx, u, remark)
	}
	return nil
}

func (s *Service) ManualAction(ctx context.Context, userID int, action, actor string) error {
	u, err := s.api.GetUser(ctx, userID)
	if err != nil {
		return err
	}
	now := time.Now().Unix()

	switch action {
	case "zero_quota":
		paidUsers, err := s.fetchPaidUsers(ctx)
		if err != nil {
			return err
		}
		if ok, reason := s.checkHardGuardrails(ctx, u, paidUsers); !ok {
			return fmt.Errorf("blocked by hard guardrail: %s", reason)
		}
		if err := s.executeZeroQuota(ctx, u, []string{"manual_risk_action"}, s.sm.Get().Risk.UpdateRemark); err != nil {
			return err
		}
		_, err = s.store.DB.Exec(
			`UPDATE risk_cases SET status='acted', verdict='abuse', action_taken='manual_zero_quota', reverted=0, updated_at=? WHERE user_id=?`,
			now, userID,
		)
		s.store.RecordAudit(actor, "manual_zero_quota", fmt.Sprintf("user:%d", userID), u.Username)
		return err

	case "revert":
		var quotaBefore int
		if err := s.store.DB.QueryRow(`SELECT quota_before FROM risk_cases WHERE user_id = ?`, userID).Scan(&quotaBefore); err != nil {
			return err
		}
		if quotaBefore > 0 {
			if err := s.api.AdjustUserQuota(ctx, userID, "override", quotaBefore); err != nil {
				return err
			}
		}
		_, err = s.store.DB.Exec(
			`UPDATE risk_cases SET status='dismissed', verdict='clean', whitelisted=1, reverted=1, action_taken='reverted', updated_at=? WHERE user_id=?`,
			now, userID,
		)
		s.store.RecordAudit(actor, "revert_and_whitelist", fmt.Sprintf("user:%d", userID), fmt.Sprintf("restored_quota=%d", quotaBefore))
		return err

	case "whitelist":
		_, err = s.store.DB.Exec(
			`UPDATE risk_cases SET status='dismissed', verdict='clean', whitelisted=1, action_taken='whitelisted', updated_at=? WHERE user_id=?`,
			now, userID,
		)
		s.store.RecordAudit(actor, "whitelist_user", fmt.Sprintf("user:%d", userID), u.Username)
		return err

	case "dismiss":
		_, err = s.store.DB.Exec(
			`UPDATE risk_cases SET status='dismissed', updated_at=? WHERE user_id=?`,
			now, userID,
		)
		s.store.RecordAudit(actor, "dismiss_case", fmt.Sprintf("user:%d", userID), u.Username)
		return err

	default:
		return fmt.Errorf("unknown action: %s", action)
	}
}

func (s *Service) fetchPaidUsers(ctx context.Context) (map[int]bool, error) {
	paid := make(map[int]bool)
	page, err := s.api.ListTopUps(ctx, 1, 200, "")
	if err != nil {
		return nil, err
	}
	for _, t := range page.Items {
		if t.Status == "success" || t.CompleteTime > 0 {
			paid[t.UserID] = true
		}
	}
	return paid, nil
}

func (s *Service) getCaseMeta(userID int) (phase int, whitelisted bool, status string, err error) {
	var wl int
	err = s.store.DB.QueryRow(`SELECT phase, whitelisted, status FROM risk_cases WHERE user_id = ?`, userID).Scan(&phase, &wl, &status)
	if err == sql.ErrNoRows {
		return 0, false, "", nil
	}
	return phase, wl == 1, status, err
}

func (s *Service) circuitBreakerTripped(maxIn10m int) bool {
	if maxIn10m <= 0 {
		return false
	}
	cutoff := time.Now().Unix() - 600
	var count int
	_ = s.store.DB.QueryRow(
		`SELECT COUNT(*) FROM risk_cases WHERE status='acted' AND action_taken='zero_quota' AND updated_at >= ?`,
		cutoff,
	).Scan(&count)
	return count >= maxIn10m
}

func (s *Service) indexFeatures(userID int, f Features) {
	now := time.Now().Unix()
	insert := func(ft, fv string) {
		if fv == "" {
			return
		}
		_, _ = s.store.DB.Exec(
			`INSERT OR IGNORE INTO risk_feature_index(user_id, feature_type, feature_value, created_at) VALUES(?, ?, ?, ?)`,
			userID, ft, fv, now,
		)
	}
	insert("norm_email", f.NormalizedEmail)
	for _, ip := range f.IPs {
		insert("ip", ip)
	}
	for _, sub := range f.Subnets {
		insert("subnet", sub)
	}
	for _, ua := range f.UserAgents {
		insert("ua", ua)
	}
}

func (s *Service) findRelations(userID int, f Features) Relations {
	rel := Relations{}
	rel.SharedNormEmailUsers, _ = s.queryRelated(userID, "norm_email", []string{f.NormalizedEmail})
	rel.SharedIPUsers, rel.SharedIPAbuse = s.queryRelated(userID, "ip", f.IPs)
	rel.SharedSubnetUsers, rel.SharedSubnetAbuse = s.queryRelated(userID, "subnet", f.Subnets)
	rel.SharedUAUsers, rel.SharedUAAbuse = s.queryRelated(userID, "ua", f.UserAgents)
	return rel
}

func (s *Service) queryRelated(userID int, featureType string, values []string) (allIDs []int, abuseIDs []int) {
	seen := make(map[int]struct{})
	abuseSeen := make(map[int]struct{})
	for _, v := range values {
		if v == "" {
			continue
		}
		rows, err := s.store.DB.Query(`
			SELECT idx.user_id, COALESCE(rc.verdict, '')
			FROM risk_feature_index idx
			LEFT JOIN risk_cases rc ON rc.user_id = idx.user_id
			WHERE idx.feature_type = ? AND idx.feature_value = ? AND idx.user_id != ?
			LIMIT 20`, featureType, v, userID)
		if err != nil {
			continue
		}
		for rows.Next() {
			var uid int
			var verdict string
			if rows.Scan(&uid, &verdict) == nil {
				if _, ok := seen[uid]; !ok {
					seen[uid] = struct{}{}
					allIDs = append(allIDs, uid)
				}
				if verdict == "abuse" {
					if _, ok := abuseSeen[uid]; !ok {
						abuseSeen[uid] = struct{}{}
						abuseIDs = append(abuseIDs, uid)
					}
				}
			}
		}
		rows.Close()
	}
	return allIDs, abuseIDs
}
