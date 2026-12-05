package balance

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"strings"
	"time"

	"new-api-copilot/internal/db"
	"new-api-copilot/internal/newapi"
	"new-api-copilot/internal/notify"
	"new-api-copilot/internal/settings"
)

type Service struct {
	store  *db.Store
	sm     *settings.Manager
	api    *newapi.Client
	notify *notify.Service
}

func NewService(store *db.Store, sm *settings.Manager, api *newapi.Client, notifier *notify.Service) *Service {
	return &Service{store: store, sm: sm, api: api, notify: notifier}
}

type ChannelConfig struct {
	ChannelID       int     `json:"channel_id"`
	Name            string  `json:"name"`
	Enabled         bool    `json:"enabled"`
	MinBalance      float64 `json:"min_balance"`      // <0 means use global default
	MinHours        float64 `json:"min_hours"`        // <0 means use global default
	CriticalBalance float64 `json:"critical_balance"` // <0 means use global default
	CriticalHours   float64 `json:"critical_hours"`   // <0 means use global default
	LastPollStatus  string  `json:"last_poll_status"` // ok | error | unsupported
	LastPollError   string  `json:"last_poll_error"`
	LastPollAt      int64   `json:"last_poll_at"`
}

type ChannelSummary struct {
	ChannelID          int            `json:"channel_id"`
	Name               string         `json:"name"`
	CurrentBalance     float64        `json:"current_balance"`
	LastCheckedAt      int64          `json:"last_checked_at"`
	BurnRatePerHour    float64        `json:"burn_rate_per_hour"`
	EstimatedHoursLeft *float64       `json:"estimated_hours_left"`
	Status             string         `json:"status"` // ok | warning | critical | disabled | stale | error
	LastPollError      string         `json:"last_poll_error,omitempty"`
	Config             ChannelConfig  `json:"config"`
	History            []BalancePoint `json:"history"`
}

type BalancePoint struct {
	Balance   float64 `json:"balance"`
	CheckedAt int64   `json:"checked_at"`
}

func (s *Service) CheckOnce(ctx context.Context) (int, error) {
	cfg := s.sm.Get().Balance
	api := s.api.Pin()
	if !cfg.Enabled || !api.Configured() {
		return 0, nil
	}

	channels, err := api.ListAllEnabledChannels(ctx)
	if err != nil {
		return 0, fmt.Errorf("list channels: %w", err)
	}

	checked := 0
	for _, ch := range channels {
		if ch.ChannelInfo.IsMultiKey {
			continue
		}
		chCfg := s.getOrCreateConfig(ch.ID, ch.Name)
		if !chCfg.Enabled {
			continue
		}

		now := time.Now().Unix()
		res, err := api.UpdateChannelBalance(ctx, ch.ID)
		if err != nil {
			if isUnsupportedBalanceError(err.Error()) {
				s.recordPollStatus(ch.ID, "unsupported", err.Error(), now)
			} else {
				s.recordPollStatus(ch.ID, "error", err.Error(), now)
			}
			continue
		}
		if res.RawResponse != "" {
			s.recordPollStatus(ch.ID, "unsupported", "non-numeric raw balance response", now)
			continue
		}

		if _, err := s.store.DB.Exec(
			`INSERT INTO channel_balance_snapshots(channel_id, channel_name, balance, checked_at) VALUES(?, ?, ?, ?)`,
			ch.ID, ch.Name, res.Balance, now,
		); err != nil {
			return checked, fmt.Errorf("save balance snapshot for channel %d: %w", ch.ID, err)
		}
		s.recordPollStatus(ch.ID, "ok", "", now)
		checked++

		burnRate, rawHoursLeft := s.estimateRunway(ch.ID, res.Balance, cfg.BurnRateWindowHours)
		s.checkThresholds(ch.ID, ch.Name, res.Balance, burnRate, rawHoursLeft, chCfg, cfg)

		select {
		case <-ctx.Done():
			return checked, ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
	return checked, nil
}

func (s *Service) ListSummaries() ([]ChannelSummary, error) {
	cfg := s.sm.Get().Balance

	// Read all configs and close the cursor before running secondary queries (SQLite MaxOpenConns=1).
	configs, err := s.listChannelConfigs()
	if err != nil {
		return nil, err
	}

	now := time.Now().Unix()
	staleAfterSec := int64(cfg.IntervalMin) * 60 * 3
	if staleAfterSec < 1800 {
		staleAfterSec = 1800
	}

	summaries := make([]ChannelSummary, 0, len(configs))
	for _, cc := range configs {
		if cc.LastPollStatus == "unsupported" {
			continue
		}
		history, err := s.loadHistory(cc.ChannelID, 48)
		if err != nil {
			return nil, err
		}
		if len(history) == 0 && cc.LastPollStatus != "error" {
			continue
		}

		var latest BalancePoint
		if len(history) > 0 {
			latest = history[len(history)-1]
		}
		burnRate, rawHoursLeft := s.estimateRunway(cc.ChannelID, latest.Balance, cfg.BurnRateWindowHours)

		status := classifyStatus(latest.Balance, rawHoursLeft, cc, cfg)
		if cc.Enabled {
			if cc.LastPollStatus == "error" {
				status = "error"
			} else if latest.CheckedAt > 0 && now-latest.CheckedAt > staleAfterSec && status == "ok" {
				status = "stale"
			}
		}

		var displayHours *float64
		if rawHoursLeft != nil {
			h := math.Round(*rawHoursLeft*10) / 10
			displayHours = &h
		}

		summaries = append(summaries, ChannelSummary{
			ChannelID:          cc.ChannelID,
			Name:               cc.Name,
			CurrentBalance:     math.Round(latest.Balance*100) / 100,
			LastCheckedAt:      latest.CheckedAt,
			BurnRatePerHour:    math.Round(burnRate*1000) / 1000,
			EstimatedHoursLeft: displayHours,
			Status:             status,
			LastPollError:      cc.LastPollError,
			Config:             cc,
			History:            history,
		})
	}
	return summaries, nil
}

func (s *Service) listChannelConfigs() ([]ChannelConfig, error) {
	rows, err := s.store.DB.Query(`
		SELECT channel_id, name, enabled, min_balance, min_hours, critical_balance, critical_hours,
		       last_poll_status, last_poll_error, last_poll_at
		FROM channel_configs
		ORDER BY channel_id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var configs []ChannelConfig
	for rows.Next() {
		var cc ChannelConfig
		var enabled int
		if err := rows.Scan(
			&cc.ChannelID, &cc.Name, &enabled,
			&cc.MinBalance, &cc.MinHours, &cc.CriticalBalance, &cc.CriticalHours,
			&cc.LastPollStatus, &cc.LastPollError, &cc.LastPollAt,
		); err != nil {
			return nil, err
		}
		cc.Enabled = enabled == 1
		configs = append(configs, cc)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return configs, nil
}

func (s *Service) UpdateChannelConfig(cc ChannelConfig) error {
	enabled := 0
	if cc.Enabled {
		enabled = 1
	}
	_, err := s.store.DB.Exec(`
		INSERT INTO channel_configs(channel_id, name, enabled, min_balance, min_hours, critical_balance, critical_hours, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(channel_id) DO UPDATE SET
			enabled=excluded.enabled, min_balance=excluded.min_balance, min_hours=excluded.min_hours,
			critical_balance=excluded.critical_balance, critical_hours=excluded.critical_hours,
			updated_at=excluded.updated_at`,
		cc.ChannelID, cc.Name, enabled, cc.MinBalance, cc.MinHours, cc.CriticalBalance, cc.CriticalHours, time.Now().Unix(),
	)
	return err
}

func (s *Service) recordPollStatus(channelID int, status, errMsg string, ts int64) {
	if len(errMsg) > 300 {
		errMsg = errMsg[:300]
	}
	_, _ = s.store.DB.Exec(
		`UPDATE channel_configs SET last_poll_status = ?, last_poll_error = ?, last_poll_at = ? WHERE channel_id = ?`,
		status, errMsg, ts, channelID,
	)
}

// estimateRunway calculates hourly burn rate from consecutive negative deltas (ignoring recharge jumps).
// Returns unrounded hoursLeft so threshold comparisons are exact.
func (s *Service) estimateRunway(channelID int, currentBalance float64, windowHours int) (burnRate float64, hoursLeft *float64) {
	if windowHours <= 0 {
		windowHours = 24
	}
	cutoff := time.Now().Unix() - int64(windowHours)*3600
	rows, err := s.store.DB.Query(`
		SELECT balance, checked_at FROM channel_balance_snapshots
		WHERE channel_id = ? AND checked_at >= ?
		ORDER BY checked_at ASC`, channelID, cutoff)
	if err != nil {
		return 0, nil
	}
	defer rows.Close()

	var pts []BalancePoint
	for rows.Next() {
		var p BalancePoint
		if err := rows.Scan(&p.Balance, &p.CheckedAt); err == nil {
			pts = append(pts, p)
		}
	}
	if len(pts) < 2 {
		return 0, nil
	}

	var totalSpent, totalHours float64
	for i := 1; i < len(pts); i++ {
		dtHours := float64(pts[i].CheckedAt-pts[i-1].CheckedAt) / 3600.0
		if dtHours <= 0 || dtHours > float64(windowHours) {
			continue
		}
		delta := pts[i-1].Balance - pts[i].Balance
		if delta >= 0 {
			totalSpent += delta
			totalHours += dtHours
		}
	}
	if totalHours < 0.25 || totalSpent <= 0 {
		return 0, nil
	}

	burnRate = totalSpent / totalHours
	if burnRate > 0 && currentBalance >= 0 {
		h := currentBalance / burnRate
		hoursLeft = &h
	}
	return burnRate, hoursLeft
}

func (s *Service) checkThresholds(channelID int, name string, bal, burnRate float64, hoursLeft *float64, cc ChannelConfig, def settings.BalanceSettings) {
	status := classifyStatus(bal, hoursLeft, cc, def)
	if status != "warning" && status != "critical" {
		return
	}
	etaStr := "暂无消耗速率数据"
	if hoursLeft != nil {
		etaStr = fmt.Sprintf("约 %.1f 小时（当前消耗速率 $%.3f/h）", *hoursLeft, burnRate)
	}
	_, _, _ = s.notify.Emit(notify.AlertInput{
		Category: "balance",
		DedupKey: fmt.Sprintf("channel_balance:%d:%s", channelID, status),
		Severity: status,
		Title:    fmt.Sprintf("上游渠道 [%s] 余额%s ($%.2f)", name, map[string]string{"warning": "偏低", "critical": "告急"}[status], bal),
		Body:     fmt.Sprintf("渠道 #%d (%s)\n当前余额：$%.2f\n预计可用时间：%s", channelID, name, bal, etaStr),
	})
}

func classifyStatus(bal float64, hoursLeft *float64, cc ChannelConfig, def settings.BalanceSettings) string {
	if !cc.Enabled {
		return "disabled"
	}
	minBal := effective(cc.MinBalance, def.DefaultMinBalance)
	critBal := effective(cc.CriticalBalance, def.DefaultCriticalBalance)
	minH := effective(cc.MinHours, def.DefaultMinHours)
	critH := effective(cc.CriticalHours, def.DefaultCriticalHours)

	if (critBal > 0 && bal <= critBal) || (critH > 0 && hoursLeft != nil && *hoursLeft <= critH) {
		return "critical"
	}
	if (minBal > 0 && bal <= minBal) || (minH > 0 && hoursLeft != nil && *hoursLeft <= minH) {
		return "warning"
	}
	return "ok"
}

func effective(override, fallback float64) float64 {
	if override >= 0 {
		return override
	}
	return fallback
}

func (s *Service) getOrCreateConfig(channelID int, name string) ChannelConfig {
	var cc ChannelConfig
	var enabled int
	err := s.store.DB.QueryRow(`
		SELECT channel_id, name, enabled, min_balance, min_hours, critical_balance, critical_hours,
		       last_poll_status, last_poll_error, last_poll_at
		FROM channel_configs WHERE channel_id = ?`,
		channelID,
	).Scan(
		&cc.ChannelID, &cc.Name, &enabled,
		&cc.MinBalance, &cc.MinHours, &cc.CriticalBalance, &cc.CriticalHours,
		&cc.LastPollStatus, &cc.LastPollError, &cc.LastPollAt,
	)
	if err == sql.ErrNoRows {
		cc = ChannelConfig{
			ChannelID:       channelID,
			Name:            name,
			Enabled:         true,
			MinBalance:      -1,
			MinHours:        -1,
			CriticalBalance: -1,
			CriticalHours:   -1,
			LastPollStatus:  "ok",
		}
		_ = s.UpdateChannelConfig(cc)
		return cc
	}
	cc.Enabled = enabled == 1
	if name != "" && name != cc.Name {
		_, _ = s.store.DB.Exec(`UPDATE channel_configs SET name = ? WHERE channel_id = ?`, name, channelID)
		cc.Name = name
	}
	return cc
}

func (s *Service) loadHistory(channelID, limit int) ([]BalancePoint, error) {
	rows, err := s.store.DB.Query(`
		SELECT balance, checked_at FROM channel_balance_snapshots
		WHERE channel_id = ?
		ORDER BY checked_at DESC LIMIT ?`, channelID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var rev []BalancePoint
	for rows.Next() {
		var p BalancePoint
		if err := rows.Scan(&p.Balance, &p.CheckedAt); err != nil {
			return nil, err
		}
		rev = append(rev, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev, nil
}

func isUnsupportedBalanceError(msg string) bool {
	low := strings.ToLower(msg)
	return strings.Contains(low, "not support") || strings.Contains(low, "不支持") || strings.Contains(low, "not implemented")
}
