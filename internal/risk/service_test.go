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

// Regression test: quota + used_quota > initial_gift_quota + epsilon must block even if username changed and no topup log matched.
func TestPaidUserProtectedByQuotaCeiling(t *testing.T) {
	svc, _, _ := setupRiskTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/user/55":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data": map[string]any{
					// InitialGiftQuota is 250000 ($0.5); total 300000 ($0.6) exceeds gift + epsilon
					"id": 55, "username": "renamed_u55", "role": 1, "quota": 200000, "used_quota": 100000,
				},
			})
		default:
			http.NotFound(w, r)
		}
	})

	_, ok, reason := svc.checkHardGuardrails(context.Background(), svc.api.Pin(), 55)
	if ok || reason != "quota_exceeds_gift" {
		t.Fatalf("expected quota_exceeds_gift block, got ok=%v reason=%q", ok, reason)
	}
}

func TestBaselineSkipsExistingUsersAndEvaluatesOnlyNew(t *testing.T) {
	now := time.Now().Unix()
	var users []map[string]any
	users = []map[string]any{
		{"id": 100, "username": "old100", "role": 1, "status": 1, "email": "old@example.com", "created_at": now - 60},
		{"id": 99, "username": "old99", "role": 1, "status": 1, "email": "old99@example.com", "created_at": now - 120},
	}

	svc, store, _ := setupRiskTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/user/":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data":    map[string]any{"page": 1, "page_size": 100, "total": len(users), "items": users},
			})
		case "/api/audit", "/api/log/":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data":    map[string]any{"page": 1, "page_size": 50, "total": 0, "items": []any{}},
			})
		default:
			http.NotFound(w, r)
		}
	})

	// First scan should initialize baseline=100 and evaluate 0 existing users.
	n, err := svc.ScanOnce(context.Background())
	if err != nil {
		t.Fatalf("first scan failed: %v", err)
	}
	if n != 0 {
		t.Fatalf("expected 0 evaluated on baseline init, got %d", n)
	}
	baseID, ok, err := svc.GetBaselineUserID()
	if err != nil || !ok || baseID != 100 {
		t.Fatalf("expected baseline=100, got id=%d ok=%v err=%v", baseID, ok, err)
	}

	// Add a new user #101; only #101 should be evaluated.
	users = append([]map[string]any{
		{"id": 101, "username": "new101", "role": 1, "status": 1, "email": "new101@example.com", "created_at": now},
	}, users...)

	n, err = svc.ScanOnce(context.Background())
	if err != nil {
		t.Fatalf("second scan failed: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected 1 evaluated for new user, got %d", n)
	}

	var count int
	_ = store.DB.QueryRow(`SELECT COUNT(*) FROM risk_cases`).Scan(&count)
	if count != 1 {
		t.Fatalf("expected exactly 1 risk_case, got %d", count)
	}
	var uid int
	var llmStatus string
	var riskScore int
	_ = store.DB.QueryRow(`SELECT user_id, llm_status, risk_score FROM risk_cases LIMIT 1`).Scan(&uid, &llmStatus, &riskScore)
	if uid != 101 || llmStatus != "skipped" || riskScore != -1 {
		t.Fatalf("unexpected case row: uid=%d llm_status=%q risk_score=%d", uid, llmStatus, riskScore)
	}
}

func TestSyncDisabledUsersFeedsRelationsAndBlocksRevert(t *testing.T) {
	now := time.Now().Unix()
	svc, store, _ := setupRiskTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/user/":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data": map[string]any{
					"page": 1, "page_size": 100, "total": 2,
					"items": []map[string]any{
						{"id": 20, "username": "banned20", "role": 1, "status": 2, "email": "abuse@example.com", "created_at": now - 3600},
						{"id": 21, "username": "normal21", "role": 1, "status": 1, "email": "normal@example.com", "created_at": now - 3600},
					},
				},
			})
		case "/api/audit":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data": map[string]any{
					"page": 1, "page_size": 50, "total": 1,
					"items": []map[string]any{
						{"id": 1, "user_id": 20, "username": "banned20", "ip": "203.0.113.9", "user_agent": "bot-ua"},
					},
				},
			})
		case "/api/log/":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data":    map[string]any{"page": 1, "page_size": 50, "total": 0, "items": []any{}},
			})
		default:
			http.NotFound(w, r)
		}
	})

	syncRes, err := svc.SyncDisabledUsers(context.Background(), 1)
	if err != nil {
		t.Fatalf("SyncDisabledUsers failed: %v", err)
	}
	if syncRes.Synced != 1 || syncRes.Scanned != 2 || syncRes.Failed != 0 || syncRes.Truncated {
		t.Fatalf("expected synced=1 scanned=2 failed=0 truncated=false, got %+v", syncRes)
	}

	var status, verdict, actionTaken string
	_ = store.DB.QueryRow(`SELECT status, verdict, action_taken FROM risk_cases WHERE user_id = 20`).Scan(&status, &verdict, &actionTaken)
	if status != "acted" || verdict != "abuse" || actionTaken != "upstream_disabled" {
		t.Fatalf("unexpected disabled user row: status=%q verdict=%q action=%q", status, verdict, actionTaken)
	}

	// Revert must be rejected for upstream_disabled cases.
	if err := svc.ManualAction(context.Background(), 20, "revert", "admin:test"); err == nil {
		t.Fatal("expected revert to fail for upstream_disabled case")
	}

	// New user sharing IP 203.0.113.9, normalized email, and email domain should detect user 20 in abuse relations.
	rel := svc.findRelations(22, Features{
		EmailDomain:     "example.com",
		NormalizedEmail: "abuse@example.com",
		IPs:             []string{"203.0.113.9"},
		Subnets:         []string{"203.0.113.0/24"},
	})
	if len(rel.SharedIPAbuse) != 1 || rel.SharedIPAbuse[0] != 20 {
		t.Fatalf("expected SharedIPAbuse=[20], got %+v", rel.SharedIPAbuse)
	}
	if len(rel.SharedNormEmailUsers) != 1 || rel.SharedNormEmailUsers[0] != 20 {
		t.Fatalf("expected SharedNormEmailUsers=[20], got %+v", rel.SharedNormEmailUsers)
	}
	if len(rel.SharedNormEmailAbuse) != 1 || rel.SharedNormEmailAbuse[0] != 20 {
		t.Fatalf("expected SharedNormEmailAbuse=[20], got %+v", rel.SharedNormEmailAbuse)
	}
	if len(rel.SharedEmailDomainAbuse) != 1 || rel.SharedEmailDomainAbuse[0] != 20 {
		t.Fatalf("expected SharedEmailDomainAbuse=[20], got %+v", rel.SharedEmailDomainAbuse)
	}
}

func TestSharedEmailDomainAbuseTruncatedAndRuleScoreUnchanged(t *testing.T) {
	now := time.Now().Unix()
	svc, store, _ := setupRiskTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})

	// Seed 25 abuse users and 5 clean users under the same custom domain.
	for i := 1; i <= 25; i++ {
		_, err := store.DB.Exec(`
			INSERT INTO risk_cases(user_id, username, email, normalized_email, status, verdict, evaluated_at, updated_at)
			VALUES(?, ?, ?, ?, 'acted', 'abuse', ?, ?)`,
			100+i, "abuser", "u@sketchy-domain.xyz", "u@sketchy-domain.xyz", now+int64(i), now+int64(i))
		if err != nil {
			t.Fatal(err)
		}
		_, err = store.DB.Exec(`
			INSERT INTO risk_feature_index(user_id, feature_type, feature_value, created_at)
			VALUES(?, 'email_domain', 'sketchy-domain.xyz', ?)`,
			100+i, now+int64(i))
		if err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i <= 5; i++ {
		_, err := store.DB.Exec(`
			INSERT INTO risk_cases(user_id, username, email, normalized_email, status, verdict, evaluated_at, updated_at)
			VALUES(?, ?, ?, ?, 'clean', 'clean', ?, ?)`,
			200+i, "cleanuser", "c@sketchy-domain.xyz", "c@sketchy-domain.xyz", now+int64(i), now+int64(i))
		if err != nil {
			t.Fatal(err)
		}
		_, err = store.DB.Exec(`
			INSERT INTO risk_feature_index(user_id, feature_type, feature_value, created_at)
			VALUES(?, 'email_domain', 'sketchy-domain.xyz', ?)`,
			200+i, now+int64(i))
		if err != nil {
			t.Fatal(err)
		}
	}

	f := Features{
		EmailDomain:     "sketchy-domain.xyz",
		NormalizedEmail: "brandnew@sketchy-domain.xyz",
	}
	rel := svc.findRelations(999, f)
	if len(rel.SharedEmailDomainAbuse) != 20 {
		t.Fatalf("expected SharedEmailDomainAbuse to be truncated to 20, got %d", len(rel.SharedEmailDomainAbuse))
	}
	for _, uid := range rel.SharedEmailDomainAbuse {
		if uid >= 200 {
			t.Fatalf("expected only abuse users in SharedEmailDomainAbuse, got clean user %d", uid)
		}
	}
	// Rule score should not add points for SharedEmailDomainAbuse (left to LLM).
	if score := ScoreRules(&f, rel); score != 0 {
		t.Fatalf("expected rule_score=0 for email domain relation alone, got %d (signals=%v)", score, f.RuleSignals)
	}
}

func TestLLMFailureRecordedClearlyAndRoutedToReview(t *testing.T) {
	llmServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream llm 502 bad gateway", http.StatusBadGateway)
	}))
	t.Cleanup(llmServer.Close)

	now := time.Now().Unix()
	svc, store, sm := setupRiskTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/user/30":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data": map[string]any{
					// Disposable email gives rule_score=45 >= RuleThreshold(25), triggering LLM.
					"id": 30, "username": "u30", "role": 1, "status": 1, "email": "foo@tempmail.com", "created_at": now,
				},
			})
		case "/api/audit", "/api/log/":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data":    map[string]any{"page": 1, "page_size": 50, "total": 0, "items": []any{}},
			})
		default:
			http.NotFound(w, r)
		}
	})

	cfg := sm.Get()
	cfg.LLM.BaseURL = llmServer.URL
	cfg.LLM.APIKey = "sk-test"
	cfg.LLM.Model = "test-model"
	if err := sm.Update(cfg); err != nil {
		t.Fatal(err)
	}

	if err := svc.EvaluateUserByID(context.Background(), 30); err != nil {
		t.Fatalf("EvaluateUserByID failed: %v", err)
	}

	var ruleScore, riskScore int
	var status, verdict, actionTaken, llmStatus, llmError string
	err := store.DB.QueryRow(`
		SELECT rule_score, risk_score, status, verdict, action_taken, llm_status, llm_error
		FROM risk_cases WHERE user_id = 30`,
	).Scan(&ruleScore, &riskScore, &status, &verdict, &actionTaken, &llmStatus, &llmError)
	if err != nil {
		t.Fatal(err)
	}
	if ruleScore != 45 || riskScore != -1 {
		t.Fatalf("expected rule_score=45 risk_score=-1, got rule=%d risk=%d", ruleScore, riskScore)
	}
	if llmStatus != "failed" || llmError == "" {
		t.Fatalf("expected llm_status=failed with non-empty llm_error, got status=%q err=%q", llmStatus, llmError)
	}
	if status != "review" || verdict != "suspicious" || actionTaken != "llm_failed" {
		t.Fatalf("expected status=review verdict=suspicious action=llm_failed, got %q %q %q", status, verdict, actionTaken)
	}
}

// Regression test for P0: disabled-user archive must never overwrite a user with an active/committed
// unreverted Copilot quota action, so revert remains possible.
func TestDisabledArchiveDoesNotClobberActiveCopilotAction(t *testing.T) {
	now := time.Now().Unix()
	svc, store, _ := setupRiskTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/audit", "/api/log/":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data":    map[string]any{"page": 1, "page_size": 50, "total": 0, "items": []any{}},
			})
		default:
			http.NotFound(w, r)
		}
	})

	// Simulate an in-flight/committed quota deduction whose risk_cases row hasn't turned 'acted' yet.
	_, err := store.DB.Exec(`
		INSERT INTO risk_cases(user_id, username, status, verdict, quota_before, evaluated_at, updated_at)
		VALUES(77, 'u77', 'review', 'abuse', 250000, ?, ?)`, now, now)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.DB.Exec(`
		INSERT INTO risk_actions(user_id, username, action_type, actor, status, quota_removed, reverted, created_at)
		VALUES(77, 'u77', 'auto_zero_quota', 'system:risk', 'committed', 250000, 0, ?)`, now)
	if err != nil {
		t.Fatal(err)
	}

	archived, err := svc.recordDisabledUser(context.Background(), svc.api.Pin(), newapi.User{
		ID: 77, Username: "u77", Role: 1, Status: newapi.UserStatusDisabled,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if archived {
		t.Fatal("expected recordDisabledUser to skip user with unreverted committed action")
	}

	var status, actionTaken string
	_ = store.DB.QueryRow(`SELECT status, action_taken FROM risk_cases WHERE user_id = 77`).Scan(&status, &actionTaken)
	if status != "review" || actionTaken == "upstream_disabled" {
		t.Fatalf("case should not be overwritten by upstream_disabled, got status=%q action=%q", status, actionTaken)
	}
}

// Regression test for P1: phase-2 recheck must respect baseline_user_id and not evaluate old phase-1 cases.
func TestPhase2RecheckRespectsBaseline(t *testing.T) {
	now := time.Now().Unix()
	var getUserCalledForOld bool

	svc, store, _ := setupRiskTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/user/":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data":    map[string]any{"page": 1, "page_size": 100, "total": 0, "items": []any{}},
			})
		case "/api/user/50":
			getUserCalledForOld = true
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data":    map[string]any{"id": 50, "username": "old50", "role": 1, "status": 1, "request_count": 5, "created_at": now - 60},
			})
		case "/api/user/150":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data":    map[string]any{"id": 150, "username": "new150", "role": 1, "status": 1, "request_count": 5, "created_at": now - 60},
			})
		case "/api/audit", "/api/log/":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data":    map[string]any{"page": 1, "page_size": 50, "total": 0, "items": []any{}},
			})
		default:
			http.NotFound(w, r)
		}
	})

	if err := svc.SetBaselineUserID(100); err != nil {
		t.Fatal(err)
	}
	// Seed one phase-1 case below baseline (id=50) and one above baseline (id=150).
	_, err := store.DB.Exec(`
		INSERT INTO risk_cases(user_id, username, user_created_at, phase, status, verdict, evaluated_at, updated_at)
		VALUES(50, 'old50', ?, 1, 'clean', 'clean', ?, ?),
		      (150, 'new150', ?, 1, 'clean', 'clean', ?, ?)`,
		now-60, now-60, now-60, now-60, now-60, now-60)
	if err != nil {
		t.Fatal(err)
	}

	n, err := svc.ScanOnce(context.Background())
	if err != nil {
		t.Fatalf("ScanOnce failed: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected only user 150 to be rechecked, got n=%d", n)
	}
	if getUserCalledForOld {
		t.Fatal("phase-2 recheck must not touch user below baseline")
	}
}

// Regression test for P1 & P2: transient evidence failure makes disabled archive retryable; admin users rejected.
func TestDisabledArchiveFailureRetryableAndAdminRejected(t *testing.T) {
	failLogs := true
	svc, store, _ := setupRiskTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/user/":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data": map[string]any{
					"page": 1, "page_size": 100, "total": 1,
					"items": []map[string]any{
						{"id": 88, "username": "banned88", "role": 1, "status": 2, "email": "b88@example.com"},
					},
				},
			})
		case "/api/audit":
			if failLogs {
				http.Error(w, "temporary error", http.StatusBadGateway)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data":    map[string]any{"page": 1, "page_size": 50, "total": 0, "items": []any{}},
			})
		case "/api/log/":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data":    map[string]any{"page": 1, "page_size": 50, "total": 0, "items": []any{}},
			})
		case "/api/user/1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data":    map[string]any{"id": 1, "username": "root", "role": 100, "status": 2},
			})
		default:
			http.NotFound(w, r)
		}
	})

	// 1. Transient audit failure must not mark user 88 as acted.
	res1, err := svc.SyncDisabledUsers(context.Background(), 1)
	if err != nil {
		t.Fatalf("unexpected sync error: %v", err)
	}
	if res1.Synced != 0 || res1.Failed != 1 {
		t.Fatalf("expected synced=0 failed=1 on transient error, got %+v", res1)
	}
	var cnt int
	_ = store.DB.QueryRow(`SELECT COUNT(*) FROM risk_cases WHERE user_id = 88`).Scan(&cnt)
	if cnt != 0 {
		t.Fatalf("failed archive must not insert risk_cases row")
	}

	// 2. Retry succeeds once audit endpoint recovers.
	failLogs = false
	res2, err := svc.SyncDisabledUsers(context.Background(), 1)
	if err != nil {
		t.Fatalf("retry sync failed: %v", err)
	}
	if res2.Synced != 1 || res2.Failed != 0 {
		t.Fatalf("expected synced=1 failed=0 on retry, got %+v", res2)
	}

	// 3. EvaluateUserByID must reject disabled admin accounts.
	if err := svc.EvaluateUserByID(context.Background(), 1); err == nil {
		t.Fatal("expected EvaluateUserByID to reject admin user")
	}
}

func TestZeroQuotaAuthFailureDoesNotBlockRetry(t *testing.T) {
	now := time.Now().Unix()
	var manageCalls int
	rejectAuth := true

	svc, store, _ := setupRiskTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/user/2619":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data": map[string]any{
					"id": 2619, "username": "abuser2619", "role": 1, "status": 1,
					"quota": 250000, "used_quota": 0,
				},
			})
		case "/api/log/":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data":    map[string]any{"page": 1, "page_size": 100, "total": 0, "items": []any{}},
			})
		case "/api/user/manage":
			manageCalls++
			if rejectAuth {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"success":false,"message":"unauthorized"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		default:
			http.NotFound(w, r)
		}
	})

	_, err := store.DB.Exec(`
		INSERT INTO risk_cases(user_id, username, status, verdict, quota_before, evaluated_at, updated_at)
		VALUES(2619, 'abuser2619', 'review', 'abuse', 250000, ?, ?)`, now, now)
	if err != nil {
		t.Fatal(err)
	}

	// 1. First attempt fails with HTTP 401 (e.g. expired PAT): must record "failed", not "unknown".
	if err := svc.ManualAction(context.Background(), 2619, "zero_quota", "admin:test"); err == nil {
		t.Fatal("expected first zero_quota to fail on HTTP 401")
	}
	var actionStatus string
	if err := store.DB.QueryRow(`SELECT status FROM risk_actions WHERE user_id = 2619 ORDER BY id DESC LIMIT 1`).Scan(&actionStatus); err != nil {
		t.Fatal(err)
	}
	if actionStatus != "failed" {
		t.Fatalf("expected HTTP 401 failure to be marked failed, got %q", actionStatus)
	}

	// 2. Retry after PAT is fixed succeeds without being blocked.
	rejectAuth = false
	if err := svc.ManualAction(context.Background(), 2619, "zero_quota", "admin:test"); err != nil {
		t.Fatalf("expected retry zero_quota to succeed after PAT recovery, got: %v", err)
	}
	if manageCalls != 2 {
		t.Fatalf("expected 2 upstream manage calls, got %d", manageCalls)
	}
	var caseStatus string
	if err := store.DB.QueryRow(`SELECT status FROM risk_cases WHERE user_id = 2619`).Scan(&caseStatus); err != nil {
		t.Fatal(err)
	}
	if caseStatus != "acted" {
		t.Fatalf("expected risk_cases.status=acted, got %q", caseStatus)
	}
}

func TestManualZeroQuotaReconcilesUnknownAction(t *testing.T) {
	now := time.Now().Unix()
	userQuota := 250000
	var manageCalls int

	svc, store, _ := setupRiskTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/user/2620":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data": map[string]any{
					"id": 2620, "username": "stuck2620", "role": 1, "status": 1,
					"quota": userQuota, "used_quota": 0,
				},
			})
		case "/api/user/2621":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data": map[string]any{
					"id": 2621, "username": "stuck2621", "role": 1, "status": 1,
					"quota": 0, "used_quota": 0,
				},
			})
		case "/api/log/":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data":    map[string]any{"page": 1, "page_size": 100, "total": 0, "items": []any{}},
			})
		case "/api/user/manage":
			manageCalls++
			userQuota = 0
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		default:
			http.NotFound(w, r)
		}
	})

	// Case A: legacy stuck "unknown" action when upstream quota is still > 0.
	_, err := store.DB.Exec(`
		INSERT INTO risk_cases(user_id, username, status, verdict, quota_before, evaluated_at, updated_at)
		VALUES(2620, 'stuck2620', 'review', 'abuse', 250000, ?, ?)`, now, now)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.DB.Exec(`
		INSERT INTO risk_actions(user_id, username, action_type, actor, status, quota_removed, detail, created_at)
		VALUES(2620, 'stuck2620', 'manual_zero_quota', 'admin:test', 'unknown', 250000, 'timeout', ?)`, now-30)
	if err != nil {
		t.Fatal(err)
	}

	if err := svc.ManualAction(context.Background(), 2620, "zero_quota", "admin:test"); err != nil {
		t.Fatalf("expected manual zero_quota to reconcile unknown action and succeed, got: %v", err)
	}
	if manageCalls != 1 {
		t.Fatalf("expected 1 manage call for user 2620, got %d", manageCalls)
	}
	var oldStatus string
	if err := store.DB.QueryRow(`SELECT status FROM risk_actions WHERE user_id = 2620 ORDER BY id ASC LIMIT 1`).Scan(&oldStatus); err != nil {
		t.Fatal(err)
	}
	if oldStatus != "failed" {
		t.Fatalf("expected reconciled prior unknown row to become failed, got %q", oldStatus)
	}

	// Case B: stuck "unknown" action when upstream quota is already 0 -> promote to committed & acted without re-calling manage.
	_, err = store.DB.Exec(`
		INSERT INTO risk_cases(user_id, username, status, verdict, quota_before, evaluated_at, updated_at)
		VALUES(2621, 'stuck2621', 'review', 'abuse', 250000, ?, ?)`, now, now)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.DB.Exec(`
		INSERT INTO risk_actions(user_id, username, action_type, actor, status, quota_removed, detail, created_at)
		VALUES(2621, 'stuck2621', 'manual_zero_quota', 'admin:test', 'unknown', 250000, 'upstream 502', ?)`, now-30)
	if err != nil {
		t.Fatal(err)
	}

	if err := svc.ManualAction(context.Background(), 2621, "zero_quota", "admin:test"); err != nil {
		t.Fatalf("expected reconciliation when quota already 0 to succeed, got: %v", err)
	}
	if manageCalls != 1 {
		t.Fatalf("expected no extra manage call when upstream quota is already 0, got %d", manageCalls)
	}
	var caseStatus, actStatus string
	_ = store.DB.QueryRow(`SELECT status FROM risk_cases WHERE user_id = 2621`).Scan(&caseStatus)
	_ = store.DB.QueryRow(`SELECT status FROM risk_actions WHERE user_id = 2621 ORDER BY id DESC LIMIT 1`).Scan(&actStatus)
	if caseStatus != "acted" || actStatus != "committed" {
		t.Fatalf("expected case=acted action=committed, got case=%q action=%q", caseStatus, actStatus)
	}
	// Verify revert still works using the preserved quota_removed=250000.
	if err := svc.ManualAction(context.Background(), 2621, "revert", "admin:test"); err != nil {
		t.Fatalf("expected revert after reconciliation to succeed, got: %v", err)
	}
}

func TestManualZeroQuotaWhenAlreadyZeroMarksAbuseAndAllowsRevert(t *testing.T) {
	now := time.Now().Unix()
	var manageCalls int

	svc, store, _ := setupRiskTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/user/2701":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data": map[string]any{
					"id": 2701, "username": "usedup", "role": 1, "quota": 0, "used_quota": 250000,
				},
			})
		case "/api/user/2702":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true,
				"data": map[string]any{
					"id": 2702, "username": "adminzero", "role": 10, "quota": 0, "used_quota": 0,
				},
			})
		case "/api/user/manage":
			manageCalls++
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		default:
			http.NotFound(w, r)
		}
	})

	_, err := store.DB.Exec(`
		INSERT INTO risk_cases(user_id, username, status, verdict, quota_before, used_quota, evaluated_at, updated_at)
		VALUES(2701, 'usedup', 'review', 'suspicious', 250000, 10000, ?, ?)`, now, now)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.DB.Exec(`
		INSERT INTO risk_cases(user_id, username, status, verdict, quota_before, used_quota, evaluated_at, updated_at)
		VALUES(2702, 'adminzero', 'review', 'suspicious', 0, 0, ?, ?)`, now, now)
	if err != nil {
		t.Fatal(err)
	}

	// Admin user must still be blocked even if quota is 0.
	if err := svc.ManualAction(context.Background(), 2702, "zero_quota", "admin:test"); err == nil {
		t.Fatal("expected admin user with 0 quota to remain blocked")
	}

	// Normal review user who exhausted quota: no upstream quota override, marked acted + abuse.
	if err := svc.ManualAction(context.Background(), 2701, "zero_quota", "admin:test"); err != nil {
		t.Fatalf("expected manual zero_quota when quota already 0 to succeed, got: %v", err)
	}
	if manageCalls != 0 {
		t.Fatalf("expected 0 upstream manage calls when quota already 0, got %d", manageCalls)
	}

	var status, verdict, actionTaken string
	var quotaBefore, usedQuota int
	if err := store.DB.QueryRow(
		`SELECT status, verdict, action_taken, quota_before, used_quota FROM risk_cases WHERE user_id = 2701`,
	).Scan(&status, &verdict, &actionTaken, &quotaBefore, &usedQuota); err != nil {
		t.Fatal(err)
	}
	if status != "acted" || verdict != "abuse" || actionTaken != "manual_mark_abuse_zero_quota" {
		t.Fatalf("unexpected case state: status=%q verdict=%q action_taken=%q", status, verdict, actionTaken)
	}
	if quotaBefore != 0 || usedQuota != 250000 {
		t.Fatalf("unexpected quota snapshot: quota_before=%d used_quota=%d", quotaBefore, usedQuota)
	}

	// Revert should also work cleanly without calling upstream (quota_removed=0) and whitelist the user.
	if err := svc.ManualAction(context.Background(), 2701, "revert", "admin:test"); err != nil {
		t.Fatalf("expected revert on 0-quota acted case to succeed, got: %v", err)
	}
	if manageCalls != 0 {
		t.Fatalf("expected 0 upstream manage calls during 0-quota revert, got %d", manageCalls)
	}
	var wl, reverted int
	if err := store.DB.QueryRow(
		`SELECT status, verdict, whitelisted, reverted FROM risk_cases WHERE user_id = 2701`,
	).Scan(&status, &verdict, &wl, &reverted); err != nil {
		t.Fatal(err)
	}
	if status != "dismissed" || verdict != "clean" || wl != 1 || reverted != 1 {
		t.Fatalf("unexpected reverted case state: status=%q verdict=%q wl=%d reverted=%d", status, verdict, wl, reverted)
	}
}
