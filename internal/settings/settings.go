package settings

import (
	"fmt"
	"net/url"
	"strings"
	"sync"

	"new-api-copilot/internal/config"
	"new-api-copilot/internal/db"
)

type AppSettings struct {
	NewAPI  NewAPISettings  `json:"new_api"`
	LLM     LLMSettings     `json:"llm"`
	SMTP    SMTPSettings    `json:"smtp"`
	Risk    RiskSettings    `json:"risk"`
	Monitor MonitorSettings `json:"monitor"`
	Balance BalanceSettings `json:"balance"`
}

type NewAPISettings struct {
	BaseURL     string `json:"base_url"`
	AdminToken  string `json:"admin_token"`
	AdminUserID int    `json:"admin_user_id"` // Legacy compatibility only; scoped PAT uses Authorization header.
}

type LLMSettings struct {
	BaseURL     string  `json:"base_url"`
	APIKey      string  `json:"api_key"`
	Model       string  `json:"model"`
	Temperature float64 `json:"temperature"`
	TimeoutSec  int     `json:"timeout_sec"`
}

type SMTPSettings struct {
	Enabled   bool   `json:"enabled"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Username  string `json:"username"`
	Password  string `json:"password"`
	From      string `json:"from"`
	To        string `json:"to"`
	UseTLS    bool   `json:"use_tls"`
	CooldownM int    `json:"cooldown_minutes"`
}

type RiskSettings struct {
	Enabled                 bool    `json:"enabled"`
	DryRun                  bool    `json:"dry_run"`
	OnlyNewUsers            bool    `json:"only_new_users"`
	ScanIntervalSec         int     `json:"scan_interval_sec"`
	RuleThreshold           int     `json:"rule_threshold"`
	AutoActionMinRuleScore  int     `json:"auto_action_min_rule_score"`
	SuspiciousThreshold     int     `json:"suspicious_threshold"`
	AutoActionThreshold     int     `json:"auto_action_threshold"`
	AutoActionMinConfidence float64 `json:"auto_action_min_confidence"`
	InitialGiftQuota        int     `json:"initial_gift_quota"`
	MaxUserAgeDays          int     `json:"max_user_age_days"`
	CircuitBreakerMax10m    int     `json:"circuit_breaker_max_10m"`
	UpdateRemark            bool    `json:"update_remark"`
	GitHubAPIToken          string  `json:"github_api_token"`
	UseGitHubAPI            bool    `json:"use_github_api"`
}

type MonitorSettings struct {
	Enabled              bool    `json:"enabled"`
	IntervalSec          int     `json:"interval_sec"`
	WindowSec            int     `json:"window_sec"`
	MinRequests          int     `json:"min_requests"`
	ErrorRateThreshold   float64 `json:"error_rate_threshold"`
	ModelErrorRateThresh float64 `json:"model_error_rate_threshold"`
	ModelMinRequests     int     `json:"model_min_requests"`
	ClientGoneStallSec   int     `json:"client_gone_stall_sec"`
	P95FRTThresholdMs    float64 `json:"p95_frt_threshold_ms"`
	HostMonitorEnabled   bool    `json:"host_monitor_enabled"`
	HostDiskPath         string  `json:"host_disk_path"`
	CPUThreshold         float64 `json:"cpu_threshold"`
	MemoryThreshold      float64 `json:"memory_threshold"`
	DiskThreshold        float64 `json:"disk_threshold"`
	LLMSummaryEnabled    bool    `json:"llm_summary_enabled"`
}

type BalanceSettings struct {
	Enabled                bool    `json:"enabled"`
	IntervalMin            int     `json:"interval_min"`
	DefaultMinBalance      float64 `json:"default_min_balance"`
	DefaultCriticalBalance float64 `json:"default_critical_balance"`
	DefaultMinHours        float64 `json:"default_min_hours"`
	DefaultCriticalHours   float64 `json:"default_critical_hours"`
	BurnRateWindowHours    int     `json:"burn_rate_window_hours"`
}

func Default(cfg *config.Config) AppSettings {
	return AppSettings{
		NewAPI: NewAPISettings{
			BaseURL:     cfg.NewAPIBaseURL,
			AdminToken:  cfg.NewAPIAdminToken,
			AdminUserID: cfg.NewAPIAdminUser,
		},
		LLM: LLMSettings{
			BaseURL:     "https://api.openai.com/v1",
			Model:       "gpt-4o-mini",
			Temperature: 0.1,
			TimeoutSec:  45,
		},
		SMTP: SMTPSettings{
			Port:      465,
			UseTLS:    true,
			CooldownM: 30,
		},
		Risk: RiskSettings{
			Enabled:                 true,
			DryRun:                  true,
			OnlyNewUsers:            true,
			ScanIntervalSec:         120,
			RuleThreshold:           25,
			AutoActionMinRuleScore:  45,
			SuspiciousThreshold:     60,
			AutoActionThreshold:     85,
			AutoActionMinConfidence: 0.85,
			InitialGiftQuota:        250000, // $0.5 at 500000 quota/$
			MaxUserAgeDays:          7,
			CircuitBreakerMax10m:    20,
			UpdateRemark:            false, // Opt-in: new-api PUT /api/user/ rewrites profile fields alongside remark.
			UseGitHubAPI:            true,
		},
		Monitor: MonitorSettings{
			Enabled:              true,
			IntervalSec:          60,
			WindowSec:            300,
			MinRequests:          10,
			ErrorRateThreshold:   0.20,
			ModelErrorRateThresh: 0.35,
			ModelMinRequests:     5,
			ClientGoneStallSec:   15,
			P95FRTThresholdMs:    15000,
			HostMonitorEnabled:   cfg.HostMonitor,
			HostDiskPath:         cfg.HostDiskPath,
			CPUThreshold:         85,
			MemoryThreshold:      85,
			DiskThreshold:        85,
			LLMSummaryEnabled:    false,
		},
		Balance: BalanceSettings{
			Enabled:                true,
			IntervalMin:            20,
			DefaultMinBalance:      5.0,
			DefaultCriticalBalance: 1.0,
			DefaultMinHours:        24.0,
			DefaultCriticalHours:   6.0,
			BurnRateWindowHours:    24,
		},
	}
}

func Validate(s AppSettings) error {
	if s.NewAPI.BaseURL != "" {
		u, err := url.Parse(s.NewAPI.BaseURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("invalid new_api.base_url")
		}
	}
	if s.Risk.ScanIntervalSec < 30 || s.Risk.ScanIntervalSec > 86400 {
		return fmt.Errorf("risk.scan_interval_sec must be in [30, 86400]")
	}
	if s.Risk.RuleThreshold < 0 || s.Risk.RuleThreshold > 100 ||
		s.Risk.AutoActionMinRuleScore < 0 || s.Risk.AutoActionMinRuleScore > 100 ||
		s.Risk.SuspiciousThreshold < 0 || s.Risk.SuspiciousThreshold > 100 ||
		s.Risk.AutoActionThreshold < 1 || s.Risk.AutoActionThreshold > 100 {
		return fmt.Errorf("risk score thresholds must be within valid 0..100 bounds")
	}
	if s.Risk.AutoActionMinConfidence <= 0 || s.Risk.AutoActionMinConfidence > 1 {
		return fmt.Errorf("risk.auto_action_min_confidence must be in (0, 1]")
	}
	if s.Risk.CircuitBreakerMax10m <= 0 {
		return fmt.Errorf("risk.circuit_breaker_max_10m must be > 0")
	}
	if s.Risk.InitialGiftQuota <= 0 {
		return fmt.Errorf("risk.initial_gift_quota must be > 0")
	}
	if s.Risk.MaxUserAgeDays <= 0 {
		return fmt.Errorf("risk.max_user_age_days must be > 0")
	}
	if s.Monitor.IntervalSec < 20 || s.Monitor.IntervalSec > 3600 || s.Monitor.WindowSec < 60 || s.Monitor.WindowSec > 86400 {
		return fmt.Errorf("monitor.interval_sec in [20, 3600] and monitor.window_sec in [60, 86400] required")
	}
	if s.Monitor.ErrorRateThreshold <= 0 || s.Monitor.ErrorRateThreshold > 1 ||
		s.Monitor.ModelErrorRateThresh <= 0 || s.Monitor.ModelErrorRateThresh > 1 {
		return fmt.Errorf("monitor error rate thresholds must be in (0, 1]")
	}
	if s.Balance.IntervalMin < 5 || s.Balance.IntervalMin > 1440 || s.Balance.BurnRateWindowHours < 1 || s.Balance.BurnRateWindowHours > 720 {
		return fmt.Errorf("balance.interval_min in [5, 1440] and burn_rate_window_hours in [1, 720] required")
	}
	if s.SMTP.Enabled {
		if strings.TrimSpace(s.SMTP.Host) == "" || s.SMTP.Port <= 0 || s.SMTP.Port > 65535 ||
			strings.TrimSpace(s.SMTP.From) == "" || strings.TrimSpace(s.SMTP.To) == "" {
			return fmt.Errorf("smtp host, port, from, and to are required when smtp is enabled")
		}
	}
	return nil
}

type Manager struct {
	mu    sync.RWMutex
	store *db.Store
	data  AppSettings
}

const (
	settingsKey       = "app_settings"
	boundGatewayKey   = "bound_gateway_url"
)

func NewManager(store *db.Store, cfg *config.Config) (*Manager, error) {
	def := Default(cfg)
	found, err := store.GetSetting(settingsKey, &def)
	if err != nil {
		return nil, err
	}
	if err := Validate(def); err != nil {
		return nil, fmt.Errorf("invalid persisted/default settings: %w", err)
	}
	if !found {
		if err := store.SetSetting(settingsKey, def); err != nil {
			return nil, err
		}
	}
	// Only bind the gateway once both BaseURL and AdminToken are configured.
	if def.NewAPI.BaseURL != "" && def.NewAPI.AdminToken != "" {
		norm := normalizeGatewayURL(def.NewAPI.BaseURL)
		var bound string
		hasBound, err := store.GetSetting(boundGatewayKey, &bound)
		if err != nil {
			return nil, err
		}
		if !hasBound {
			if err := store.SetSetting(boundGatewayKey, norm); err != nil {
				return nil, err
			}
		} else if bound != norm {
			return nil, fmt.Errorf("database is bound to gateway %q, cannot start with %q", bound, norm)
		}
	}
	return &Manager{store: store, data: def}, nil
}

func (m *Manager) Get() AppSettings {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.data
}

func (m *Manager) Update(next AppSettings) error {
	next.NewAPI.BaseURL = strings.TrimRight(strings.TrimSpace(next.NewAPI.BaseURL), "/")
	if err := Validate(next); err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	// Bind only when a real gateway connection (BaseURL + AdminToken) is configured.
	if next.NewAPI.BaseURL != "" && next.NewAPI.AdminToken != "" {
		norm := normalizeGatewayURL(next.NewAPI.BaseURL)
		var bound string
		hasBound, err := m.store.GetSetting(boundGatewayKey, &bound)
		if err != nil {
			return err
		}
		if hasBound && bound != "" && bound != norm {
			return fmt.Errorf("database is bound to gateway %q; use a fresh database to switch to %q", bound, norm)
		}
		if !hasBound {
			if err := m.store.SetSetting(boundGatewayKey, norm); err != nil {
				return err
			}
		}
	}

	if err := m.store.SetSetting(settingsKey, next); err != nil {
		return err
	}
	m.data = next
	return nil
}

// normalizeGatewayURL lowercases scheme and host while preserving path case.
func normalizeGatewayURL(raw string) string {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(raw), "/"))
	if err != nil {
		return strings.TrimRight(strings.TrimSpace(raw), "/")
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	return strings.TrimRight(u.String(), "/")
}
