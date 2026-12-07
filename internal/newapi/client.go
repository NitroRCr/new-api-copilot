package newapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"new-api-copilot/internal/settings"
)

const (
	LogTypeTopup   = 1
	LogTypeConsume = 2
	LogTypeManage  = 3
	LogTypeSystem  = 4
	LogTypeError   = 5
	LogTypeRefund  = 6
	LogTypeLogin   = 7

	UserStatusEnabled  = 1
	UserStatusDisabled = 2

	MaxPageSize = 100

	// Defaults aligned with new-api's GlobalAPIRateLimit (360 req / 180s = 2 req/s per IP).
	// Keep sustained pace at 1.5 req/s (667ms interval) with a small burst so multi-page queries
	// and concurrent schedulers leave headroom for human dashboard traffic on the same IP.
	defaultMinInterval      = 667 * time.Millisecond
	defaultBurst            = 3
	defaultMaxRetry429      = 3
	defaultBaseRetryBackoff = 2 * time.Second
	defaultMaxRetryBackoff  = 30 * time.Second
	defaultMaxCooldown      = 30 * time.Second
)

// rateLimiter enforces a shared token-bucket pace plus a global cooldown deadline
// whenever upstream responds with HTTP 429.
type rateLimiter struct {
	mu            sync.Mutex
	interval      time.Duration
	burst         float64
	tokens        float64
	lastRefill    time.Time
	cooldownUntil time.Time
}

func newRateLimiter(interval time.Duration, burst int) *rateLimiter {
	if interval <= 0 {
		return nil
	}
	if burst < 1 {
		burst = 1
	}
	return &rateLimiter{
		interval:   interval,
		burst:      float64(burst),
		tokens:     float64(burst),
		lastRefill: time.Now(),
	}
}

func (l *rateLimiter) Wait(ctx context.Context) error {
	if l == nil {
		return nil
	}
	for {
		l.mu.Lock()
		now := time.Now()
		if now.Before(l.cooldownUntil) {
			wait := time.Until(l.cooldownUntil)
			l.mu.Unlock()
			if err := sleepCtx(ctx, wait); err != nil {
				return err
			}
			continue
		}
		if elapsed := now.Sub(l.lastRefill); elapsed > 0 {
			l.tokens += float64(elapsed) / float64(l.interval)
			if l.tokens > l.burst {
				l.tokens = l.burst
			}
			l.lastRefill = now
		}
		if l.tokens >= 1 {
			l.tokens -= 1
			l.mu.Unlock()
			return nil
		}
		need := 1 - l.tokens
		wait := time.Duration(need * float64(l.interval))
		if wait < time.Millisecond {
			wait = time.Millisecond
		}
		l.mu.Unlock()
		if err := sleepCtx(ctx, wait); err != nil {
			return err
		}
	}
}

// Penalize pauses all callers sharing this limiter until at least now+d and drains burst tokens.
func (l *rateLimiter) Penalize(d time.Duration) {
	if l == nil || d <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	until := time.Now().Add(d)
	if until.After(l.cooldownUntil) {
		l.cooldownUntil = until
	}
	l.tokens = 0
	l.lastRefill = l.cooldownUntil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

type Client struct {
	http             *http.Client
	sm               *settings.Manager
	pinned           *settings.NewAPISettings
	limiter          *rateLimiter
	maxRetry429      int
	baseRetryBackoff time.Duration
	maxRetryBackoff  time.Duration
	maxCooldown      time.Duration
}

func NewClient(sm *settings.Manager) *Client {
	return &Client{
		http:             newHTTPClient(),
		sm:               sm,
		limiter:          newRateLimiter(defaultMinInterval, defaultBurst),
		maxRetry429:      defaultMaxRetry429,
		baseRetryBackoff: defaultBaseRetryBackoff,
		maxRetryBackoff:  defaultMaxRetryBackoff,
		maxCooldown:      defaultMaxCooldown,
	}
}

// NewPinnedClient creates a client bound to a fixed connection snapshot.
func NewPinnedClient(cfg settings.NewAPISettings) *Client {
	c := cfg
	c.BaseURL = strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	return &Client{
		http:             newHTTPClient(),
		pinned:           &c,
		limiter:          newRateLimiter(defaultMinInterval, defaultBurst),
		maxRetry429:      defaultMaxRetry429,
		baseRetryBackoff: defaultBaseRetryBackoff,
		maxRetryBackoff:  defaultMaxRetryBackoff,
		maxCooldown:      defaultMaxCooldown,
	}
}

// SetRateLimit overrides the client's pacing interval and burst (mainly for tests or custom tuning).
// Passing interval <= 0 disables client-side pacing.
func (c *Client) SetRateLimit(interval time.Duration, burst int) {
	c.limiter = newRateLimiter(interval, burst)
}

func newHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 20 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// Refuse cross-origin redirects so admin tokens never leak outside the bound gateway.
			if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
				return fmt.Errorf("refusing cross-host redirect to %s", req.URL.Host)
			}
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
	}
}

// Pin returns a shallow client pinned to the current settings snapshot for one job,
// sharing the parent HTTP client and rate limiter so concurrent jobs stay within the same upstream budget.
func (c *Client) Pin() *Client {
	cfg := c.connSettings()
	return &Client{
		http:             c.http,
		pinned:           &cfg,
		limiter:          c.limiter,
		maxRetry429:      c.maxRetry429,
		baseRetryBackoff: c.baseRetryBackoff,
		maxRetryBackoff:  c.maxRetryBackoff,
		maxCooldown:      c.maxCooldown,
	}
}

func (c *Client) connSettings() settings.NewAPISettings {
	if c.pinned != nil {
		return *c.pinned
	}
	return c.sm.Get().NewAPI
}

func (c *Client) Configured() bool {
	cfg := c.connSettings()
	return cfg.BaseURL != "" && cfg.AdminToken != ""
}

type apiEnvelope[T any] struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
	Data    T      `json:"data"`
}

type PageData[T any] struct {
	Page     int `json:"page"`
	PageSize int `json:"page_size"`
	Total    int `json:"total"`
	Items    []T `json:"items"`
}

type User struct {
	ID           int             `json:"id"`
	Username     string          `json:"username"`
	DisplayName  string          `json:"display_name"`
	Role         int             `json:"role"`
	Status       int             `json:"status"`
	Email        string          `json:"email"`
	GitHubID     string          `json:"github_id"`
	Quota        int             `json:"quota"`
	UsedQuota    int             `json:"used_quota"`
	RequestCount int             `json:"request_count"`
	Group        string          `json:"group"`
	InviterID    int             `json:"inviter_id"`
	Remark       string          `json:"remark"`
	CreatedAt    int64           `json:"created_at"`
	LastLoginAt  int64           `json:"last_login_at"`
	DeletedAt    json.RawMessage `json:"DeletedAt"`
}

func (u User) IsDeleted() bool {
	raw := strings.TrimSpace(string(u.DeletedAt))
	if raw == "" || raw == "null" || raw == `""` {
		return false
	}
	// GORM DeletedAt marshals as RFC3339 string or {"Time":"...","Valid":true}
	var obj struct {
		Valid bool `json:"Valid"`
	}
	if json.Unmarshal(u.DeletedAt, &obj) == nil {
		return obj.Valid
	}
	return true
}

func (u User) IsDisabled() bool {
	return u.Status == UserStatusDisabled
}

type AuditLog struct {
	ID         int    `json:"id"`
	UserID     int    `json:"user_id"`
	Username   string `json:"username"`
	CreatedAt  int64  `json:"created_at"`
	Category   string `json:"category"`
	Action     string `json:"action"`
	AuthMethod string `json:"auth_method"`
	IP         string `json:"ip"`
	UserAgent  string `json:"user_agent"`
	Route      string `json:"route"`
	Status     int    `json:"status"`
	Success    bool   `json:"success"`
	Content    string `json:"content"`
}

type UsageLog struct {
	ID               int    `json:"id"`
	UserID           int    `json:"user_id"`
	CreatedAt        int64  `json:"created_at"`
	Type             int    `json:"type"`
	Content          string `json:"content"`
	Username         string `json:"username"`
	TokenName        string `json:"token_name"`
	ModelName        string `json:"model_name"`
	Quota            int    `json:"quota"`
	PromptTokens     int    `json:"prompt_tokens"`
	CompletionTokens int    `json:"completion_tokens"`
	UseTime          int    `json:"use_time"`
	IsStream         bool   `json:"is_stream"`
	ChannelID        int    `json:"channel"`
	ChannelName      string `json:"channel_name"`
	TokenID          int    `json:"token_id"`
	Group            string `json:"group"`
	IP               string `json:"ip"`
	RequestID        string `json:"request_id"`
	Other            string `json:"other"`
}

type TopUp struct {
	ID              int     `json:"id"`
	UserID          int     `json:"user_id"`
	Amount          int64   `json:"amount"`
	Money           float64 `json:"money"`
	TradeNo         string  `json:"trade_no"`
	PaymentMethod   string  `json:"payment_method"`
	PaymentProvider string  `json:"payment_provider"`
	CreateTime      int64   `json:"create_time"`
	CompleteTime    int64   `json:"complete_time"`
	Status          string  `json:"status"`
}

type Channel struct {
	ID                 int     `json:"id"`
	Type               int     `json:"type"`
	Status             int     `json:"status"`
	Name               string  `json:"name"`
	Balance            float64 `json:"balance"`
	BalanceUpdatedTime int64   `json:"balance_updated_time"`
	UsedQuota          int64   `json:"used_quota"`
	Group              string  `json:"group"`
	ChannelInfo        struct {
		IsMultiKey bool `json:"is_multi_key"`
	} `json:"channel_info"`
}

type PerformanceStats struct {
	MemoryStats struct {
		Alloc        uint64 `json:"alloc"`
		Sys          uint64 `json:"sys"`
		NumGC        uint32 `json:"num_gc"`
		NumGoroutine int    `json:"num_goroutine"`
	} `json:"memory_stats"`
	DiskSpaceInfo struct {
		Total       uint64  `json:"total"`
		Free        uint64  `json:"free"`
		Used        uint64  `json:"used"`
		UsedPercent float64 `json:"used_percent"`
	} `json:"disk_space_info"`
}

type SystemInstance struct {
	NodeName   string          `json:"node_name"`
	Status     string          `json:"status"`
	StartedAt  int64           `json:"started_at"`
	LastSeenAt int64           `json:"last_seen_at"`
	Info       json.RawMessage `json:"info"`
}

// APIError describes an error from a new-api request where we know whether the
// upstream server definitely did not apply the requested mutation (DefiniteNoEffect).
type APIError struct {
	Method           string
	Path             string
	StatusCode       int
	Body             string
	DefiniteNoEffect bool
}

func (e *APIError) Error() string {
	if e.StatusCode > 0 {
		return fmt.Sprintf("new-api %s %s returned HTTP %d: %s", e.Method, e.Path, e.StatusCode, e.Body)
	}
	return e.Body
}

// IsDefiniteNoEffect reports whether err guarantees that the upstream mutation was NOT executed
// (e.g. client-side validation/config failure, HTTP 4xx such as 401/403 PAT failure, or business rejection success=false).
// Network errors, timeouts, HTTP 5xx, and response decode errors return false because the server may have committed.
func IsDefiniteNoEffect(err error) bool {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.DefiniteNoEffect
	}
	return false
}

func (c *Client) doJSON(ctx context.Context, method, path string, query url.Values, body any, out any) error {
	cfg := c.connSettings()
	if cfg.BaseURL == "" || cfg.AdminToken == "" {
		return &APIError{
			Method:           method,
			Path:             path,
			Body:             "new-api connection is not configured",
			DefiniteNoEffect: true,
		}
	}

	fullURL := strings.TrimRight(cfg.BaseURL, "/") + path
	if len(query) > 0 {
		fullURL += "?" + query.Encode()
	}

	var rawBody []byte
	if body != nil {
		var err error
		rawBody, err = json.Marshal(body)
		if err != nil {
			return &APIError{
				Method:           method,
				Path:             path,
				Body:             fmt.Sprintf("marshal request: %v", err),
				DefiniteNoEffect: true,
			}
		}
	}

	maxAttempts := 1
	if method == http.MethodGet && c.maxRetry429 > 0 {
		maxAttempts += c.maxRetry429
	}

	for attempt := 0; attempt < maxAttempts; attempt++ {
		if err := c.limiter.Wait(ctx); err != nil {
			return &APIError{
				Method:           method,
				Path:             path,
				Body:             err.Error(),
				DefiniteNoEffect: true,
			}
		}

		var reqBody io.Reader
		if rawBody != nil {
			reqBody = bytes.NewReader(rawBody)
		}
		req, err := http.NewRequestWithContext(ctx, method, fullURL, reqBody)
		if err != nil {
			return &APIError{
				Method:           method,
				Path:             path,
				Body:             err.Error(),
				DefiniteNoEffect: true,
			}
		}
		req.Header.Set("Authorization", "Bearer "+cfg.AdminToken)
		if cfg.AdminUserID > 0 {
			req.Header.Set("New-Api-User", strconv.Itoa(cfg.AdminUserID))
		}
		if rawBody != nil {
			req.Header.Set("Content-Type", "application/json")
		}

		resp, err := c.http.Do(req)
		if err != nil {
			return err
		}
		respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if readErr != nil {
			return readErr
		}

		if resp.StatusCode == http.StatusTooManyRequests {
			delay := c.retryAfterDelay(resp.Header.Get("Retry-After"), attempt)
			c.limiter.Penalize(delay)
			if attempt+1 < maxAttempts {
				if err := sleepCtx(ctx, delay); err != nil {
					return err
				}
				continue
			}
			return &APIError{
				Method:           method,
				Path:             path,
				StatusCode:       resp.StatusCode,
				Body:             strings.TrimSpace(string(respBytes)),
				DefiniteNoEffect: true,
			}
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return &APIError{
				Method:           method,
				Path:             path,
				StatusCode:       resp.StatusCode,
				Body:             strings.TrimSpace(string(respBytes)),
				DefiniteNoEffect: resp.StatusCode >= 400 && resp.StatusCode < 500,
			}
		}
		if out != nil {
			if err := json.Unmarshal(respBytes, out); err != nil {
				return fmt.Errorf("decode new-api %s %s: %w", method, path, err)
			}
		}
		return nil
	}
	return fmt.Errorf("new-api %s %s exhausted retries", method, path)
}

func (c *Client) retryAfterDelay(headerVal string, attempt int) time.Duration {
	maxWait := c.maxRetryBackoff
	if maxWait <= 0 {
		maxWait = defaultMaxRetryBackoff
	}
	maxCool := c.maxCooldown
	if maxCool <= 0 {
		maxCool = defaultMaxCooldown
	}
	if maxCool < maxWait {
		maxWait = maxCool
	}

	if d, ok := parseRetryAfter(headerVal); ok && d > 0 {
		if d > maxWait {
			return maxWait
		}
		return d
	}

	base := c.baseRetryBackoff
	if base <= 0 {
		base = defaultBaseRetryBackoff
	}
	wait := base << attempt
	if wait <= 0 || wait > maxWait {
		wait = maxWait
	}
	// Add up to 25% jitter so concurrent callers don't synchronize retries.
	jitter := time.Duration(rand.Int64N(int64(wait/4) + 1))
	wait += jitter
	if wait > maxWait {
		wait = maxWait
	}
	return wait
}

func parseRetryAfter(val string) (time.Duration, bool) {
	val = strings.TrimSpace(val)
	if val == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(val); err == nil {
		if secs <= 0 {
			return 0, false
		}
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(val); err == nil {
		d := time.Until(t)
		if d <= 0 {
			return 0, false
		}
		return d, true
	}
	return 0, false
}

func (c *Client) PingStatus(ctx context.Context) error {
	var env apiEnvelope[map[string]any]
	if err := c.doJSON(ctx, http.MethodGet, "/api/status", nil, nil, &env); err != nil {
		return err
	}
	if !env.Success {
		return fmt.Errorf("status check failed: %s", env.Message)
	}
	return nil
}

func (c *Client) ListUsers(ctx context.Context, page, pageSize int, sortBy, sortOrder string) (PageData[User], error) {
	if pageSize <= 0 || pageSize > MaxPageSize {
		pageSize = MaxPageSize
	}
	q := url.Values{}
	q.Set("p", strconv.Itoa(page))
	q.Set("page_size", strconv.Itoa(pageSize))
	if sortBy != "" {
		q.Set("sort_by", sortBy)
	}
	if sortOrder != "" {
		q.Set("sort_order", sortOrder)
	}
	var env apiEnvelope[PageData[User]]
	if err := c.doJSON(ctx, http.MethodGet, "/api/user/", q, nil, &env); err != nil {
		return PageData[User]{}, err
	}
	if !env.Success {
		return PageData[User]{}, fmt.Errorf("list users: %s", env.Message)
	}
	return env.Data, nil
}

func (c *Client) GetUser(ctx context.Context, id int) (User, error) {
	var env apiEnvelope[User]
	if err := c.doJSON(ctx, http.MethodGet, fmt.Sprintf("/api/user/%d", id), nil, nil, &env); err != nil {
		return User{}, err
	}
	if !env.Success {
		return User{}, fmt.Errorf("get user %d: %s", id, env.Message)
	}
	return env.Data, nil
}

func (c *Client) ListAuditLogs(ctx context.Context, username string, page, pageSize int) (PageData[AuditLog], error) {
	if pageSize <= 0 || pageSize > MaxPageSize {
		pageSize = MaxPageSize
	}
	q := url.Values{}
	q.Set("p", strconv.Itoa(page))
	q.Set("page_size", strconv.Itoa(pageSize))
	if username != "" {
		q.Set("username", username)
	}
	var env apiEnvelope[PageData[AuditLog]]
	if err := c.doJSON(ctx, http.MethodGet, "/api/audit", q, nil, &env); err != nil {
		return PageData[AuditLog]{}, err
	}
	if !env.Success {
		return PageData[AuditLog]{}, fmt.Errorf("list audit logs: %s", env.Message)
	}
	return env.Data, nil
}

type LogQuery struct {
	Type           int
	StartTimestamp int64
	EndTimestamp   int64
	Username       string
	Page           int
	PageSize       int
}

func (c *Client) ListLogs(ctx context.Context, lq LogQuery) (PageData[UsageLog], error) {
	q := url.Values{}
	if lq.Page <= 0 {
		lq.Page = 1
	}
	if lq.PageSize <= 0 || lq.PageSize > MaxPageSize {
		lq.PageSize = MaxPageSize
	}
	q.Set("p", strconv.Itoa(lq.Page))
	q.Set("page_size", strconv.Itoa(lq.PageSize))
	if lq.Type > 0 {
		q.Set("type", strconv.Itoa(lq.Type))
	}
	if lq.StartTimestamp > 0 {
		q.Set("start_timestamp", strconv.FormatInt(lq.StartTimestamp, 10))
	}
	if lq.EndTimestamp > 0 {
		q.Set("end_timestamp", strconv.FormatInt(lq.EndTimestamp, 10))
	}
	if lq.Username != "" {
		q.Set("username", lq.Username)
	}
	var env apiEnvelope[PageData[UsageLog]]
	if err := c.doJSON(ctx, http.MethodGet, "/api/log/", q, nil, &env); err != nil {
		return PageData[UsageLog]{}, err
	}
	if !env.Success {
		return PageData[UsageLog]{}, fmt.Errorf("list logs: %s", env.Message)
	}
	return env.Data, nil
}

// ListLogsBounded paginates up to maxPages. Returns truncated=true if more rows exist.
func (c *Client) ListLogsBounded(ctx context.Context, lq LogQuery, maxPages int) ([]UsageLog, bool, error) {
	if maxPages <= 0 {
		maxPages = 10
	}
	lq.PageSize = MaxPageSize
	var all []UsageLog
	for p := 1; p <= maxPages; p++ {
		lq.Page = p
		page, err := c.ListLogs(ctx, lq)
		if err != nil {
			return nil, false, err
		}
		all = append(all, page.Items...)
		if len(page.Items) < MaxPageSize || len(all) >= page.Total {
			return all, false, nil
		}
	}
	return all, true, nil
}

func (c *Client) ListTopUps(ctx context.Context, page, pageSize int, keyword string) (PageData[TopUp], error) {
	if pageSize <= 0 || pageSize > MaxPageSize {
		pageSize = MaxPageSize
	}
	q := url.Values{}
	q.Set("p", strconv.Itoa(page))
	q.Set("page_size", strconv.Itoa(pageSize))
	if keyword != "" {
		q.Set("keyword", keyword)
	}
	var env apiEnvelope[PageData[TopUp]]
	if err := c.doJSON(ctx, http.MethodGet, "/api/user/topup", q, nil, &env); err != nil {
		return PageData[TopUp]{}, err
	}
	if !env.Success {
		return PageData[TopUp]{}, fmt.Errorf("list topups: %s", env.Message)
	}
	return env.Data, nil
}

func (c *Client) AdjustUserQuota(ctx context.Context, userID int, mode string, value int) error {
	payload := map[string]any{
		"id":     userID,
		"action": "add_quota",
		"mode":   mode,
		"value":  value,
	}
	var env apiEnvelope[any]
	if err := c.doJSON(ctx, http.MethodPost, "/api/user/manage", nil, payload, &env); err != nil {
		return err
	}
	if !env.Success {
		return &APIError{
			Method:           http.MethodPost,
			Path:             "/api/user/manage",
			Body:             fmt.Sprintf("adjust user %d quota: %s", userID, env.Message),
			DefiniteNoEffect: true,
		}
	}
	return nil
}

func (c *Client) UpdateUserRemark(ctx context.Context, userID int, remark string) error {
	// Fetch fresh user record immediately before PUT to minimize race with concurrent edits.
	u, err := c.GetUser(ctx, userID)
	if err != nil {
		return err
	}
	if len(remark) > 250 {
		remark = remark[:250]
	}
	finalRemark := remark
	if u.Remark != "" && !strings.Contains(u.Remark, "[copilot-risk]") {
		finalRemark = u.Remark + " | " + remark
		if len(finalRemark) > 250 {
			finalRemark = finalRemark[:250]
		}
	}
	payload := map[string]any{
		"id":           u.ID,
		"username":     u.Username,
		"display_name": u.DisplayName,
		"group":        u.Group,
		"remark":       finalRemark,
	}
	var env apiEnvelope[any]
	if err := c.doJSON(ctx, http.MethodPut, "/api/user/", nil, payload, &env); err != nil {
		return err
	}
	if !env.Success {
		return fmt.Errorf("update user %d remark: %s", userID, env.Message)
	}
	return nil
}

func (c *Client) ListChannels(ctx context.Context, page, pageSize int) (PageData[Channel], error) {
	if pageSize <= 0 || pageSize > MaxPageSize {
		pageSize = MaxPageSize
	}
	q := url.Values{}
	q.Set("p", strconv.Itoa(page))
	q.Set("page_size", strconv.Itoa(pageSize))
	q.Set("status", "enabled")
	var env apiEnvelope[PageData[Channel]]
	if err := c.doJSON(ctx, http.MethodGet, "/api/channel/", q, nil, &env); err != nil {
		return PageData[Channel]{}, err
	}
	if !env.Success {
		return PageData[Channel]{}, fmt.Errorf("list channels: %s", env.Message)
	}
	return env.Data, nil
}

func (c *Client) ListAllEnabledChannels(ctx context.Context) ([]Channel, error) {
	var all []Channel
	for p := 1; p <= 20; p++ {
		page, err := c.ListChannels(ctx, p, MaxPageSize)
		if err != nil {
			return nil, err
		}
		all = append(all, page.Items...)
		if len(page.Items) < MaxPageSize || len(all) >= page.Total {
			break
		}
	}
	return all, nil
}

type BalanceUpdateResult struct {
	Success     bool    `json:"success"`
	Message     string  `json:"message"`
	Balance     float64 `json:"balance"`
	RawResponse string  `json:"raw_response"`
}

func (c *Client) UpdateChannelBalance(ctx context.Context, channelID int) (BalanceUpdateResult, error) {
	var res BalanceUpdateResult
	if err := c.doJSON(ctx, http.MethodGet, fmt.Sprintf("/api/channel/update_balance/%d", channelID), nil, nil, &res); err != nil {
		return res, err
	}
	if !res.Success {
		return res, fmt.Errorf("update channel %d balance: %s", channelID, res.Message)
	}
	return res, nil
}

func (c *Client) GetPerformanceStats(ctx context.Context) (PerformanceStats, error) {
	var env apiEnvelope[PerformanceStats]
	if err := c.doJSON(ctx, http.MethodGet, "/api/performance/stats", nil, nil, &env); err != nil {
		return PerformanceStats{}, err
	}
	if !env.Success {
		return PerformanceStats{}, fmt.Errorf("get performance stats: %s", env.Message)
	}
	return env.Data, nil
}

func (c *Client) ListSystemInstances(ctx context.Context) ([]SystemInstance, error) {
	var env apiEnvelope[[]SystemInstance]
	if err := c.doJSON(ctx, http.MethodGet, "/api/system-info/instances", nil, nil, &env); err != nil {
		return nil, err
	}
	if !env.Success {
		return nil, fmt.Errorf("list system instances: %s", env.Message)
	}
	return env.Data, nil
}
