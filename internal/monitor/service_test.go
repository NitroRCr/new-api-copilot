package monitor

import (
	"testing"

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
