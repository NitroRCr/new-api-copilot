package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

type Config struct {
	ListenAddr       string
	DBPath           string
	AdminUser        string
	AdminPassword    string
	SessionSecret    string
	WebDistDir       string
	HostMonitor      bool
	HostDiskPath     string
	NewAPIBaseURL    string
	NewAPIAdminToken string
	NewAPIAdminUser  int
}

func Load() (*Config, error) {
	cfg := &Config{
		ListenAddr:       envOr("COPILOT_LISTEN_ADDR", ":8090"),
		DBPath:           envOr("COPILOT_DB_PATH", "./data/copilot.db"),
		AdminUser:        envOr("COPILOT_ADMIN_USER", "admin"),
		AdminPassword:    strings.TrimSpace(os.Getenv("COPILOT_ADMIN_PASSWORD")),
		SessionSecret:    strings.TrimSpace(os.Getenv("COPILOT_SESSION_SECRET")),
		WebDistDir:       envOr("COPILOT_WEB_DIST", "./web/dist"),
		HostMonitor:      envBool("COPILOT_HOST_MONITOR", false),
		HostDiskPath:     envOr("COPILOT_HOST_DISK_PATH", "/"),
		NewAPIBaseURL:    strings.TrimRight(strings.TrimSpace(os.Getenv("NEW_API_BASE_URL")), "/"),
		NewAPIAdminToken: strings.TrimSpace(os.Getenv("NEW_API_ADMIN_TOKEN")),
		NewAPIAdminUser:  envInt("NEW_API_ADMIN_USER_ID", 1),
	}

	if cfg.AdminPassword == "" {
		return nil, fmt.Errorf("COPILOT_ADMIN_PASSWORD is required")
	}
	if cfg.SessionSecret == "" {
		cfg.SessionSecret = cfg.AdminPassword + "::copilot-session-v1"
	}
	return cfg, nil
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}

func envInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}
