package db

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

type Store struct {
	DB *sql.DB
}

func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create db dir: %w", err)
	}
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)", path)
	conn, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	conn.SetMaxOpenConns(1)
	if err := conn.Ping(); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}
	s := &Store{DB: conn}
	if err := s.migrate(); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("migrate sqlite: %w", err)
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.DB.Close()
}

func (s *Store) migrate() error {
	schema := `
CREATE TABLE IF NOT EXISTS settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL,
	updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS risk_cases (
	user_id INTEGER PRIMARY KEY,
	username TEXT NOT NULL,
	display_name TEXT NOT NULL DEFAULT '',
	email TEXT NOT NULL DEFAULT '',
	normalized_email TEXT NOT NULL DEFAULT '',
	github_id TEXT NOT NULL DEFAULT '',
	user_created_at INTEGER NOT NULL DEFAULT 0,
	quota_before INTEGER NOT NULL DEFAULT 0,
	used_quota INTEGER NOT NULL DEFAULT 0,
	request_count INTEGER NOT NULL DEFAULT 0,
	phase INTEGER NOT NULL DEFAULT 1,
	rule_score INTEGER NOT NULL DEFAULT 0,
	risk_score INTEGER NOT NULL DEFAULT 0,
	confidence REAL NOT NULL DEFAULT 0,
	verdict TEXT NOT NULL DEFAULT 'pending',
	status TEXT NOT NULL DEFAULT 'pending',
	action_taken TEXT NOT NULL DEFAULT 'none',
	dry_run INTEGER NOT NULL DEFAULT 1,
	reasons_json TEXT NOT NULL DEFAULT '[]',
	features_json TEXT NOT NULL DEFAULT '{}',
	relations_json TEXT NOT NULL DEFAULT '{}',
	llm_raw TEXT NOT NULL DEFAULT '',
	llm_status TEXT NOT NULL DEFAULT '',
	llm_error TEXT NOT NULL DEFAULT '',
	whitelisted INTEGER NOT NULL DEFAULT 0,
	reverted INTEGER NOT NULL DEFAULT 0,
	evaluated_at INTEGER NOT NULL DEFAULT 0,
	updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_risk_cases_status ON risk_cases(status, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_risk_cases_verdict ON risk_cases(verdict, updated_at DESC);

CREATE TABLE IF NOT EXISTS risk_actions (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER NOT NULL,
	username TEXT NOT NULL,
	action_type TEXT NOT NULL,
	actor TEXT NOT NULL,
	status TEXT NOT NULL,
	quota_removed INTEGER NOT NULL DEFAULT 0,
	reverted INTEGER NOT NULL DEFAULT 0,
	reverted_at INTEGER NOT NULL DEFAULT 0,
	detail TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_risk_actions_user ON risk_actions(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_risk_actions_breaker ON risk_actions(action_type, status, created_at DESC);

CREATE TABLE IF NOT EXISTS risk_feature_index (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	user_id INTEGER NOT NULL,
	feature_type TEXT NOT NULL,
	feature_value TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	UNIQUE(user_id, feature_type, feature_value)
);
CREATE INDEX IF NOT EXISTS idx_rfi_lookup ON risk_feature_index(feature_type, feature_value);

CREATE TABLE IF NOT EXISTS github_user_cache (
	github_id TEXT PRIMARY KEY,
	login TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL DEFAULT '',
	public_repos INTEGER NOT NULL DEFAULT 0,
	followers INTEGER NOT NULL DEFAULT 0,
	fetched_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS channel_configs (
	channel_id INTEGER PRIMARY KEY,
	name TEXT NOT NULL DEFAULT '',
	enabled INTEGER NOT NULL DEFAULT 1,
	min_balance REAL NOT NULL DEFAULT -1,
	min_hours REAL NOT NULL DEFAULT -1,
	critical_balance REAL NOT NULL DEFAULT -1,
	critical_hours REAL NOT NULL DEFAULT -1,
	last_poll_status TEXT NOT NULL DEFAULT 'ok',
	last_poll_error TEXT NOT NULL DEFAULT '',
	last_poll_at INTEGER NOT NULL DEFAULT 0,
	updated_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS channel_balance_snapshots (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	channel_id INTEGER NOT NULL,
	channel_name TEXT NOT NULL DEFAULT '',
	balance REAL NOT NULL,
	checked_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cbs_channel_time ON channel_balance_snapshots(channel_id, checked_at DESC);

CREATE TABLE IF NOT EXISTS monitor_snapshots (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	checked_at INTEGER NOT NULL,
	gateway_ok INTEGER NOT NULL,
	total_requests INTEGER NOT NULL,
	failed_requests INTEGER NOT NULL,
	fallback_requests INTEGER NOT NULL,
	stalled_requests INTEGER NOT NULL,
	error_rate REAL NOT NULL,
	p95_frt_ms REAL NOT NULL,
	cpu_percent REAL NOT NULL,
	mem_percent REAL NOT NULL,
	disk_percent REAL NOT NULL,
	goroutines INTEGER NOT NULL,
	detail_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_ms_time ON monitor_snapshots(checked_at DESC);

CREATE TABLE IF NOT EXISTS monitor_pending_errors (
	request_id TEXT PRIMARY KEY,
	model_name TEXT NOT NULL DEFAULT '',
	err_text TEXT NOT NULL DEFAULT '',
	first_seen_at INTEGER NOT NULL,
	last_seen_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mpe_last_seen ON monitor_pending_errors(last_seen_at);

CREATE TABLE IF NOT EXISTS alerts (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	category TEXT NOT NULL,
	dedup_key TEXT NOT NULL,
	severity TEXT NOT NULL,
	title TEXT NOT NULL,
	body TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'open',
	notified INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL,
	resolved_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_dedup ON alerts(dedup_key, created_at DESC);

CREATE TABLE IF NOT EXISTS alert_cooldowns (
	dedup_key TEXT PRIMARY KEY,
	last_sent_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	actor TEXT NOT NULL,
	action TEXT NOT NULL,
	target TEXT NOT NULL,
	detail TEXT NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_events(created_at DESC);
`
	if _, err := s.DB.Exec(schema); err != nil {
		return err
	}

	// Idempotent column additions for existing databases upgraded in place.
	alters := []string{
		`ALTER TABLE channel_configs ADD COLUMN last_poll_status TEXT NOT NULL DEFAULT 'ok'`,
		`ALTER TABLE channel_configs ADD COLUMN last_poll_error TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE channel_configs ADD COLUMN last_poll_at INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE risk_cases ADD COLUMN llm_status TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE risk_cases ADD COLUMN llm_error TEXT NOT NULL DEFAULT ''`,
	}
	for _, stmt := range alters {
		if _, err := s.DB.Exec(stmt); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			return err
		}
	}

	// Idempotent backfill of email_domain index from existing risk_cases.
	if _, err := s.DB.Exec(`
		INSERT OR IGNORE INTO risk_feature_index(user_id, feature_type, feature_value, created_at)
		SELECT
			user_id,
			'email_domain',
			LOWER(SUBSTR(normalized_email, INSTR(normalized_email, '@') + 1)),
			CASE WHEN updated_at > 0 THEN updated_at ELSE evaluated_at END
		FROM risk_cases
		WHERE INSTR(normalized_email, '@') > 0
		  AND LENGTH(SUBSTR(normalized_email, INSTR(normalized_email, '@') + 1)) > 0
	`); err != nil {
		return err
	}
	return nil
}

func (s *Store) GetSetting(key string, dst any) (bool, error) {
	var raw string
	err := s.DB.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&raw)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, json.Unmarshal([]byte(raw), dst)
}

func (s *Store) SetSetting(key string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = s.DB.Exec(
		`INSERT INTO settings(key, value, updated_at) VALUES(?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, string(raw), time.Now().Unix(),
	)
	return err
}

// SetSettingIfAbsent inserts a setting only if the key does not already exist.
// Returns true if inserted, false if an existing value was preserved.
func (s *Store) SetSettingIfAbsent(key string, value any) (bool, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return false, err
	}
	res, err := s.DB.Exec(
		`INSERT OR IGNORE INTO settings(key, value, updated_at) VALUES(?, ?, ?)`,
		key, string(raw), time.Now().Unix(),
	)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// EnsureSecret returns an existing persisted random secret or generates and stores one.
func (s *Store) EnsureSecret(key string) (string, error) {
	var existing string
	found, err := s.GetSetting(key, &existing)
	if err != nil {
		return "", err
	}
	if found && len(existing) >= 32 {
		return existing, nil
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	secret := hex.EncodeToString(buf)
	if err := s.SetSetting(key, secret); err != nil {
		return "", err
	}
	return secret, nil
}

func (s *Store) RecordAudit(actor, action, target, detail string) {
	_, _ = s.DB.Exec(
		`INSERT INTO audit_events(actor, action, target, detail, created_at) VALUES(?, ?, ?, ?, ?)`,
		actor, action, target, detail, time.Now().Unix(),
	)
}
