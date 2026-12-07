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

	ws := svc.GetWindowSummary()
	if ws.WindowSec != 300 || ws.SliceCount != 2 || ws.TotalRequests != 200 || ws.FailedRequests != 40 {
		t.Fatalf("unexpected window summary: %+v", ws)
	}
}

func TestInFlightFallbackRetryDeferredAndReconciled(t *testing.T) {
	store, err := db.Open(filepath.Join(t.TempDir(), "mon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	svc := &Service{store: store}
	cfg := settings.MonitorSettings{ClientGoneStallSec: 15}
	t0 := time.Now().Unix()

	retryOther := `{"admin_info":{"use_channel":["1"],"request_policy":[{"attempt":1,"decision":{"action":"failure"}},{"attempt":1,"decision":{"action":"retry","reason":"retry_status_matched"}}]}}`
	stopOther := `{"admin_info":{"use_channel":["1","2"],"request_policy":[{"attempt":2,"decision":{"action":"stop","reason":"attempt_budget_exhausted"}}]}}`

	// Slice 1 (t0):
	// - req-fb-ok fails attempt 1 with action=retry (fallback still in-flight) -> must NOT count as failed
	// - req-fb-stop fails attempt 1 with action=retry (will later stop) -> must NOT count yet
	// - req-fb-orphan fails attempt 1 with action=retry (will never get consume/stop, e.g. getChannel failed) -> deferred
	// - req-immediate-stop fails with action=stop -> immediately counted as failed
	snap1 := &Snapshot{CheckedAt: t0, GatewayOK: true}
	svc.analyzeLogsAt(nil, []newapi.UsageLog{
		{ID: 1, RequestID: "req-fb-ok", ModelName: "gpt-4o", CreatedAt: t0, Content: "channel 1 502", Other: retryOther},
		{ID: 2, RequestID: "req-fb-stop", ModelName: "gpt-4o", CreatedAt: t0, Content: "channel 1 502", Other: retryOther},
		{ID: 3, RequestID: "req-fb-orphan", ModelName: "claude-3", CreatedAt: t0, Content: "channel 1 503", Other: retryOther},
		{ID: 4, RequestID: "req-immediate-stop", ModelName: "gpt-4o", CreatedAt: t0, Content: "channel 1 500", Other: stopOther},
	}, cfg, snap1, t0)

	if snap1.TotalRequests != 1 || snap1.FailedRequests != 1 {
		t.Fatalf("slice 1: expected 1 total / 1 failed (only immediate stop), got total=%d failed=%d", snap1.TotalRequests, snap1.FailedRequests)
	}

	// Slice 2 (t0 + 60):
	// - req-fb-ok finishes on channel 2 (consume log) -> counted once as success + fallback, pending cleared
	// - req-fb-stop fails final attempt with action=stop -> counted once as failed, pending cleared
	// - req-fb-orphan is only 60s old (< 120s grace) -> still pending, not promoted yet
	snap2 := &Snapshot{CheckedAt: t0 + 60, GatewayOK: true}
	svc.analyzeLogsAt(
		[]newapi.UsageLog{
			{ID: 10, RequestID: "req-fb-ok", ModelName: "gpt-4o", CreatedAt: t0 + 45, Other: `{"frt":500,"admin_info":{"use_channel":["1","2"]}}`},
		},
		[]newapi.UsageLog{
			{ID: 11, RequestID: "req-fb-stop", ModelName: "gpt-4o", CreatedAt: t0 + 50, Content: "channel 2 502", Other: stopOther},
		},
		cfg, snap2, t0+60,
	)

	if snap2.TotalRequests != 2 || snap2.FailedRequests != 1 || snap2.FallbackRequests != 1 {
		t.Fatalf("slice 2: expected total=2 failed=1 fallback=1, got total=%d failed=%d fallback=%d",
			snap2.TotalRequests, snap2.FailedRequests, snap2.FallbackRequests)
	}

	// Slice 3 (t0 + 130):
	// - req-fb-orphan exceeded pendingRetryGraceSec (120s) without consume/stop -> promoted to confirmed failure
	snap3 := &Snapshot{CheckedAt: t0 + 130, GatewayOK: true}
	svc.analyzeLogsAt(nil, nil, cfg, snap3, t0+130)

	if snap3.TotalRequests != 1 || snap3.FailedRequests != 1 {
		t.Fatalf("slice 3: expected orphan promoted (total=1 failed=1), got total=%d failed=%d", snap3.TotalRequests, snap3.FailedRequests)
	}
	if len(snap3.Detail.Models) != 1 || snap3.Detail.Models[0].Model != "claude-3" || snap3.Detail.Models[0].Failed != 1 {
		t.Fatalf("slice 3: unexpected model stat for promoted orphan: %+v", snap3.Detail.Models)
	}

	// Slice 4 (t0 + 190): orphan already cleared, nothing double-counted.
	snap4 := &Snapshot{CheckedAt: t0 + 190, GatewayOK: true}
	svc.analyzeLogsAt(nil, nil, cfg, snap4, t0+190)
	if snap4.TotalRequests != 0 || snap4.FailedRequests != 0 {
		t.Fatalf("slice 4: expected 0/0 after orphan cleared, got total=%d failed=%d", snap4.TotalRequests, snap4.FailedRequests)
	}
}
