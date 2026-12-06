package newapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"new-api-copilot/internal/settings"
)

func TestClientRetry429OnGetRespectsRetryAfter(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n <= 2 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte("rate limited"))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"data":    map[string]any{"ok": true},
		})
	}))
	defer srv.Close()

	client := NewPinnedClient(settings.NewAPISettings{
		BaseURL:    srv.URL,
		AdminToken: "tok",
	})
	client.SetRateLimit(0, 1)
	client.maxCooldown = 50 * time.Millisecond
	client.maxRetryBackoff = 50 * time.Millisecond

	start := time.Now()
	if err := client.PingStatus(context.Background()); err != nil {
		t.Fatalf("expected PingStatus to succeed after 429 retries, got: %v", err)
	}
	if got := attempts.Load(); got != 3 {
		t.Fatalf("expected 3 attempts, got %d", got)
	}
	if elapsed := time.Since(start); elapsed < 80*time.Millisecond {
		t.Fatalf("expected backoff wait across retries, elapsed=%v", elapsed)
	}
}

func TestClientDoesNotRetry429OnPost(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte("rate limited"))
	}))
	defer srv.Close()

	client := NewPinnedClient(settings.NewAPISettings{
		BaseURL:    srv.URL,
		AdminToken: "tok",
	})
	client.SetRateLimit(0, 1)
	client.maxCooldown = 20 * time.Millisecond
	client.maxRetryBackoff = 20 * time.Millisecond

	err := client.AdjustUserQuota(context.Background(), 1, "set", 0)
	if err == nil {
		t.Fatalf("expected error on 429 POST")
	}
	if got := attempts.Load(); got != 1 {
		t.Fatalf("POST must not be retried on 429, got %d attempts", got)
	}
}

func TestPinSharesRateLimiterAcrossClients(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"data":    map[string]any{"ok": true},
		})
	}))
	defer srv.Close()

	base := NewPinnedClient(settings.NewAPISettings{
		BaseURL:    srv.URL,
		AdminToken: "tok",
	})
	base.SetRateLimit(40*time.Millisecond, 1)

	p1 := base.Pin()
	p2 := base.Pin()

	start := time.Now()
	if err := p1.PingStatus(context.Background()); err != nil {
		t.Fatalf("p1 failed: %v", err)
	}
	if err := p2.PingStatus(context.Background()); err != nil {
		t.Fatalf("p2 failed: %v", err)
	}
	if err := p1.PingStatus(context.Background()); err != nil {
		t.Fatalf("p1 second call failed: %v", err)
	}
	elapsed := time.Since(start)
	if calls.Load() != 3 {
		t.Fatalf("expected 3 calls, got %d", calls.Load())
	}
	// Burst=1 means 1st call is immediate, 2nd & 3rd each wait ~40ms => >=70ms.
	if elapsed < 70*time.Millisecond {
		t.Fatalf("expected pinned clients to share rate limiter (~80ms), got %v", elapsed)
	}
}

func TestRateLimiterHonorsContextCancel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"data":    map[string]any{"ok": true},
		})
	}))
	defer srv.Close()

	client := NewPinnedClient(settings.NewAPISettings{
		BaseURL:    srv.URL,
		AdminToken: "tok",
	})
	client.SetRateLimit(2*time.Second, 1)

	// Consume the single burst token.
	if err := client.PingStatus(context.Background()); err != nil {
		t.Fatalf("first call failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := client.PingStatus(ctx)
	if err == nil {
		t.Fatalf("expected context deadline exceeded")
	}
	if elapsed := time.Since(start); elapsed > 300*time.Millisecond {
		t.Fatalf("expected fast cancellation, took %v", elapsed)
	}
}
