package monitor

import (
	"path/filepath"
	"testing"
	"time"

	"new-api-copilot/internal/db"
	"new-api-copilot/internal/newapi"
	"new-api-copilot/internal/settings"
)

// Regression test for Medium #9: fallback distinct-channel counting, non-overwriting error merge, and client_gone stall.
func TestAnalyzeLogsOutcomeClassification(t *testing.T) {
	svc := &Service{}
	cfg := settings.MonitorSettings{ClientGoneStallSec: 15}
	snap := &Snapshot{}

	consume := []newapi.UsageLog{
		// 1. Succeeded after switching from channel 1 to channel 2 => fallback=true, failed=false
		{ID: 1, RequestID: "req-fallback", ModelName: "gpt-4o", Other: `{"frt":400,"admin_info":{"use_channel":["1","2"]},"stream_status":{"status":"ok","end_reason":"done"}}`},
		// 2. Retried same channel twice => NOT counted as fallback
		{ID: 2, RequestID: "req-same-ch", ModelName: "gpt-4o", Other: `{"frt":300,"admin_info":{"use_channel":["1","1"]},"stream_status":{"status":"ok","end_reason":"done"}}`},
		// 3. Stream timeout failure => failed=true, stalled=true (must not be erased by matching error log)
		{ID: 3, RequestID: "req-timeout", ModelName: "gpt-4o", Other: `{"frt":12000,"stream_status":{"status":"error","end_reason":"timeout","end_error":"upstream timeout"}}`},
		// 4. client_gone after 20s with 0 completion tokens => failed=true, stalled=true
		{ID: 4, RequestID: "req-stall", ModelName: "claude-3", UseTime: 20, CompletionTokens: 0, Other: `{"stream_status":{"status":"error","end_reason":"client_gone"}}`},
		// 5. client_gone after partial output => normal user stop, NOT failed
		{ID: 5, RequestID: "req-stop", ModelName: "claude-3", UseTime: 20, CompletionTokens: 120, Other: `{"stream_status":{"status":"error","end_reason":"client_gone"}}`},
	}

	errs := []newapi.UsageLog{
		// Matching error for req-fallback (already succeeded) => should not count as failed
		{ID: 10, RequestID: "req-fallback", ModelName: "gpt-4o", Content: "channel 1 returned 502"},
		// Matching error for req-timeout => should NOT overwrite stalled/frt
		{ID: 11, RequestID: "req-timeout", ModelName: "gpt-4o", Content: "upstream error"},
		// Upstream rate limit must NOT be ignored as client error
		{ID: 12, RequestID: "req-429", ModelName: "gpt-4o", Content: "upstream rate_limit_exceeded"},
		// End-user insufficient quota SHOULD be ignored
		{ID: 13, RequestID: "req-quota", ModelName: "gpt-4o", Content: "insufficient_user_quota"},
	}

	svc.analyzeLogs(consume, errs, cfg, snap)

	if snap.TotalRequests != 6 {
		t.Fatalf("expected 6 total requests, got %d", snap.TotalRequests)
	}
	if snap.FailedRequests != 3 {
		t.Fatalf("expected 3 failed requests (timeout, stall, 429), got %d", snap.FailedRequests)
	}
	if snap.StalledRequests != 2 {
		t.Fatalf("expected 2 stalled requests (timeout + client_gone stall), got %d", snap.StalledRequests)
	}
	if snap.FallbackRequests != 1 {
		t.Fatalf("expected 1 distinct-channel fallback, got %d", snap.FallbackRequests)
	}
	if snap.P95FRTMs != 12000 {
		t.Fatalf("expected P95 FRT 12000ms preserved, got %v", snap.P95FRTMs)
	}
}

func TestIncrementalSliceAndSlidingWindowAggregate(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "mon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	svc := &Service{store: store}
	now := time.Now().Unix()

	// Empty DB: first slice covers intervalSec (60s) rather than full windowSec (300s).
	if got := svc.nextSliceStart(now, 60, 300); got != now-59 {
		t.Fatalf("first slice start = %d, want %d", got, now-59)
	}

	// Save two 60s slices inside a 300s window.
	if err := svc.saveSnapshot(&Snapshot{
		CheckedAt:      now - 60,
		GatewayOK:      true,
		TotalRequests:  100,
		FailedRequests: 5,
		P95FRTMs:       800,
		Detail: SnapshotDetail{
			Models: []ModelStat{{Model: "gpt-4o", Total: 100, Failed: 5}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := svc.saveSnapshot(&Snapshot{
		CheckedAt:      now,
		GatewayOK:      true,
		TotalRequests:  100,
		FailedRequests: 35,
		P95FRTMs:       2200,
		Detail: SnapshotDetail{
			Models: []ModelStat{{Model: "gpt-4o", Total: 100, Failed: 35}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Next slice should start contiguously at lastChecked+1.
	if got := svc.nextSliceStart(now+60, 60, 300); got != now+1 {
		t.Fatalf("contiguous slice start = %d, want %d", got, now+1)
	}

	agg, degraded := svc.aggregateWindow(now-300, now)
	if degraded {
		t.Fatal("expected non-degraded aggregate")
	}
	if agg.TotalRequests != 200 || agg.FailedRequests != 40 || agg.ErrorRate != 0.2 {
		t.Fatalf("unexpected aggregate: total=%d failed=%d rate=%v", agg.TotalRequests, agg.FailedRequests, agg.ErrorRate)
	}
	if agg.P95FRTMs != 2200 {
		t.Fatalf("expected max P95 2200, got %v", agg.P95FRTMs)
	}
	if len(agg.Detail.Models) != 1 || agg.Detail.Models[0].Total != 200 || agg.Detail.Models[0].Failed != 40 {
		t.Fatalf("unexpected model aggregate: %+v", agg.Detail.Models)
	}
}
