package settings

import (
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
	AdminUserID int    `json:"admin_user_id"`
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
	ScanIntervalSec         int     `json:"scan_interval_sec"`
	RuleThreshold           int     `json:"rule_threshold"`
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
	Enabled                bool    `json:"enabled"`
	IntervalSec            int     `json:"interval_sec"`
	WindowSec              int     `json:"window_sec"`
	MinRequests            int     `json:"min_requests"`
	ErrorRateThreshold     float64 `json:"error_rate_threshold"`
	ModelErrorRateThresh   float64 `json:"model_error_rate_threshold"`
	ModelMinRequests       int     `json:"model_min_requests"`
	ClientGoneStallSec     int     `json:"client_gone_stall_sec"`
	P95FRTThresholdMs      float64 `json:"p95_frt_threshold_ms"`
	HostMonitorEnabled     bool    `json:"host_monitor_enabled"`
	HostDiskPath           string  `json:"host_disk_path"`
	CPUThreshold           float64 `json:"cpu_threshold"`
	MemoryThreshold        float64 `json:"memory_threshold"`
	DiskThreshold          float64 `json:"disk_threshold"`
	LLMSummaryEnabled      bool    `json:"llm_summary_enabled"`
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
			ScanIntervalSec:         120,
			RuleThreshold:           25,
			SuspiciousThreshold:     60,
			AutoActionThreshold:     85,
			AutoActionMinConfidence: 0.85,
			InitialGiftQuota:        250000, // $0.5 at 500000 quota/$
			MaxUserAgeDays:          7,
			CircuitBreakerMax10m:    20,
			UpdateRemark:            true,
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

type Manager struct {
	mu    sync.RWMutex
	store *db.Store
	data  AppSettings
}

const settingsKey = "app_settings"

func NewManager(store *db.Store, cfg *config.Config) (*Manager, error) {
	def := Default(cfg)
	found, err := store.GetSetting(settingsKey, &def)
	if err != nil {
		return nil, err
	}
	if !found {
		if err := store.SetSetting(settingsKey, def); err != nil {
			return nil, err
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
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.store.SetSetting(settingsKey, next); err != nil {
		return err
	}
	m.data = next
	return nil
}
