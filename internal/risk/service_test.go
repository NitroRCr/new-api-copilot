package risk

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"new-api-copilot/internal/config"
	"new-api-copilot/internal/db"
	"new-api-copilot/internal/llm"
	"new-api-copilot/internal/newapi"
	"new-api-copilot/internal/notify"
	"new-api-copilot/internal/settings"
)

func setupRiskTestEnv(t *testing.T, handler http.HandlerFunc) (*Service, *db.Store, *settings.Manager) {
	t.Helper()
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)

	store, err := db.Open(filepath.Join(t.TempDir(), "risk.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	cfg := &config.Config{
		AdminPassword:    "strong-test-pass",
		NewAPIBaseURL:    ts.URL,
		NewAPIAdminToken: "test-token",
	}
	sm, err := settings.NewManager(store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := sm.Get()
	s.Risk.DryRun = false
	s.Risk.UseGitHubAPI = false
	s.Risk.UpdateRemark = false
	if err := sm.Update(s); err != nil {
		t.Fatal(err)
	}

	svc := NewService(store, sm, newapi.NewClient(sm), llm.NewClient(sm), notify.NewService(store, sm))
	return svc, store, sm
}

// Regression test for Critical #2: payment logs in new-api have Quota=0, and must still block zeroing.
func TestPaidUserProtectedEvenWhenTopupLogHasZeroQuota(t *testing.T) {
	var manageCalled bool
	svc, _, _ := setupRiskTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/user/42":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data": map[string]any{
					"id": 42, "username": "paiduser", "role": 1, "quota": 200000, "used_quota": 10000,
				},
			})
		case r.URL.Path == "/api/user/topup":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data":    map[string]any{"page": 1, "page_size": 100, "total": 0, "items": []any{}},
			})
		case r.URL.Path == "/api/log/":
			// new-api records online payment logs with type=1 and quota=0
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data": map[string]any{
					"page": 1, "page_size": 100, "total": 1,
					"items": []map[string]any{
						{"id": 1, "user_id": 42, "type": 1, "quota": 0, "content": "在线充值成功，充值金额: $5"},
					},
				},
			})
		case r.URL.Path == "/api/user/manage":
			manageCalled = true
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		default:
			http.NotFound(w, r)
		}
	})

	_, ok, reason := svc.checkHardGuardrails(context.Background(), svc.api.Pin(), 42)
	if ok || reason != "has_topup_log" {
		t.Fatalf("expected guardrail block has_topup_log, got ok=%v reason=%q", ok, reason)
	}
	if manageCalled {
		t.Fatal("upstream manage endpoint must not be called")
	}
}

// Regression test for High #3 & #4: whitelist protection, nonexistent case rejection, and additive one-time revert.
func TestManualActionProtectionsAndAdditiveRevert(t *testing.T) {
	var mu sync.Mutex
	var calls []map[string]any

	svc, store, _ := setupRiskTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/user/7":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data": map[string]any{
					"id": 7, "username": "abuser7", "role": 1, "quota": 250000, "used_quota": 0,
				},
			})
		case r.URL.Path == "/api/user/topup" || r.URL.Path == "/api/log/":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data":    map[string]any{"page": 1, "page_size": 100, "total": 0, "items": []any{}},
			})
		case r.URL.Path == "/api/user/manage":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			calls = append(calls, body)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		default:
			http.NotFound(w, r)
		}
	})

	// 1. Nonexistent case must fail before touching upstream.
	if err := svc.ManualAction(context.Background(), 999, "zero_quota", "admin:test"); err == nil {
		t.Fatal("expected error for nonexistent risk case")
	}

	// Seed a review case for user 7.
	now := time.Now().Unix()
	_, err := store.DB.Exec(`
		INSERT INTO risk_cases(user_id, username, status, verdict, quota_before, evaluated_at, updated_at)
		VALUES(7, 'abuser7', 'review', 'suspicious', 250000, ?, ?)`, now, now)
	if err != nil {
		t.Fatal(err)
	}

	// 2. Manual zero_quota succeeds and records committed quota_removed=250000.
	if err := svc.ManualAction(context.Background(), 7, "zero_quota", "admin:test"); err != nil {
		t.Fatalf("manual zero_quota failed: %v", err)
	}

	// 3. Revert must use mode="add" (preserving any post-zero recharge) and whitelist the user.
	if err := svc.ManualAction(context.Background(), 7, "revert", "admin:test"); err != nil {
		t.Fatalf("revert failed: %v", err)
	}
	if len(calls) != 2 || calls[1]["mode"] != "add" || calls[1]["value"].(float64) != 250000 {
		t.Fatalf("expected second manage call to add back 250000, got %+v", calls)
	}

	// 4. Second revert or zeroing a whitelisted user must be rejected.
	if err := svc.ManualAction(context.Background(), 7, "revert", "admin:test"); err == nil {
		t.Fatal("expected second revert to fail")
	}
	if err := svc.ManualAction(context.Background(), 7, "zero_quota", "admin:test"); err == nil {
		t.Fatal("expected zero_quota on whitelisted user to fail")
	}
	if err := svc.EvaluateUserByID(context.Background(), 7); err == nil {
		t.Fatal("expected reevaluate on whitelisted user to fail")
	}

	// 5. Concurrent reverts must execute upstream credit at most once.
	_, err = store.DB.Exec(`
		INSERT INTO risk_cases(user_id, username, status, verdict, quota_before, evaluated_at, updated_at)
		VALUES(8, 'abuser8', 'acted', 'abuse', 250000, ?, ?)`, now, now)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.DB.Exec(`
		INSERT INTO risk_actions(user_id, username, action_type, actor, status, quota_removed, reverted, created_at)
		VALUES(8, 'abuser8', 'auto_zero_quota', 'system:risk', 'committed', 250000, 0, ?)`, now)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- svc.ManualAction(context.Background(), 8, "revert", "admin:test")
		}()
	}
	wg.Wait()
	close(errs)

	successCount := 0
	for e := range errs {
		if e == nil {
			successCount++
		}
	}
	if successCount != 1 {
		t.Fatalf("expected exactly 1 concurrent revert to succeed, got %d", successCount)
	}

	// 6. Whitelist/dismiss must be rejected on acted cases (must use revert instead).
	_, err = store.DB.Exec(`
		INSERT INTO risk_cases(user_id, username, status, verdict, quota_before, evaluated_at, updated_at)
		VALUES(9, 'abuser9', 'acted', 'abuse', 250000, ?, ?)`, now, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.ManualAction(context.Background(), 9, "whitelist", "admin:test"); err == nil {
		t.Fatal("expected whitelist on acted case to be rejected")
	}
	if err := svc.ManualAction(context.Background(), 9, "dismiss", "admin:test"); err == nil {
		t.Fatal("expected dismiss on acted case to be rejected")
	}
}

// Regression test: topup pagination truncation must fail closed (never allow zeroing when history is incomplete).
func TestPaidUserCheckFailsClosedWhenTopupHistoryTruncated(t *testing.T) {
	svc, _, _ := setupRiskTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/user/55":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data": map[string]any{
					"id": 55, "username": "u55", "role": 1, "quota": 250000, "used_quota": 0,
				},
			})
		case r.URL.Path == "/api/user/topup":
			items := make([]map[string]any, 100)
			for i := range items {
				items[i] = map[string]any{"id": i + 1, "user_id": 9999, "status": "success"}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data":    map[string]any{"page": 1, "page_size": 100, "total": 5000, "items": items},
			})
		default:
			http.NotFound(w, r)
		}
	})

	_, ok, reason := svc.checkHardGuardrails(context.Background(), svc.api.Pin(), 55)
	if ok || reason != "topup_check_failed:topup_history_truncated" {
		t.Fatalf("expected fail-closed truncation block, got ok=%v reason=%q", ok, reason)
	}
}
