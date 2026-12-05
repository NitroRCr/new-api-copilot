package balance

import (
	"path/filepath"
	"testing"
	"time"

	"new-api-copilot/internal/config"
	"new-api-copilot/internal/db"
	"new-api-copilot/internal/newapi"
	"new-api-copilot/internal/notify"
	"new-api-copilot/internal/settings"
)

func TestClassifyStatus(t *testing.T) {
	def := settings.BalanceSettings{
		DefaultMinBalance:      5,
		DefaultCriticalBalance: 1,
		DefaultMinHours:        24,
		DefaultCriticalHours:   6,
	}
	cc := ChannelConfig{
		Enabled:         true,
		MinBalance:      -1,
		MinHours:        -1,
		CriticalBalance: -1,
		CriticalHours:   -1,
	}

	h4 := 4.0
	if got := classifyStatus(10, &h4, cc, def); got != "critical" {
		t.Fatalf("expected critical when hoursLeft=4, got %s", got)
	}

	h18 := 18.0
	if got := classifyStatus(10, &h18, cc, def); got != "warning" {
		t.Fatalf("expected warning when hoursLeft=18, got %s", got)
	}

	h48 := 48.0
	if got := classifyStatus(3.5, &h48, cc, def); got != "warning" {
		t.Fatalf("expected warning when balance=3.5, got %s", got)
	}

	if got := classifyStatus(20, &h48, cc, def); got != "ok" {
		t.Fatalf("expected ok, got %s", got)
	}
}

// Regression test for Critical #1: ListSummaries must not deadlock SQLite with MaxOpenConns(1).
func TestListSummariesNoDeadlockOnSingleConnPool(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	sm, err := settings.NewManager(store, &config.Config{AdminPassword: "test-password-123"})
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(store, sm, newapi.NewClient(sm), notify.NewService(store, sm))

	now := time.Now().Unix()
	if err := svc.UpdateChannelConfig(ChannelConfig{
		ChannelID:       1,
		Name:            "openai-primary",
		Enabled:         true,
		MinBalance:      -1,
		MinHours:        -1,
		CriticalBalance: -1,
		CriticalHours:   -1,
	}); err != nil {
		t.Fatal(err)
	}
	_, err = store.DB.Exec(
		`INSERT INTO channel_balance_snapshots(channel_id, channel_name, balance, checked_at) VALUES(1, 'openai-primary', 20.0, ?), (1, 'openai-primary', 18.0, ?)`,
		now-7200, now,
	)
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	var summaries []ChannelSummary
	var listErr error
	go func() {
		summaries, listErr = svc.ListSummaries()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("ListSummaries deadlocked on single-connection SQLite pool")
	}

	if listErr != nil {
		t.Fatalf("ListSummaries error: %v", listErr)
	}
	if len(summaries) != 1 {
		t.Fatalf("expected 1 summary, got %d", len(summaries))
	}
	if summaries[0].BurnRatePerHour != 1.0 {
		t.Fatalf("expected burn rate 1.0, got %v", summaries[0].BurnRatePerHour)
	}
	if summaries[0].EstimatedHoursLeft == nil || *summaries[0].EstimatedHoursLeft != 18.0 {
		t.Fatalf("expected estimated hours left 18.0, got %v", summaries[0].EstimatedHoursLeft)
	}
}
