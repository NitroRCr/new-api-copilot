package balance

import (
	"testing"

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
