package scheduler

import (
	"context"
	"log"
	"time"

	"new-api-copilot/internal/balance"
	"new-api-copilot/internal/db"
	"new-api-copilot/internal/monitor"
	"new-api-copilot/internal/risk"
	"new-api-copilot/internal/settings"
)

type Scheduler struct {
	store   *db.Store
	sm      *settings.Manager
	risk    *risk.Service
	monitor *monitor.Service
	balance *balance.Service
}

func New(store *db.Store, sm *settings.Manager, r *risk.Service, m *monitor.Service, b *balance.Service) *Scheduler {
	return &Scheduler{store: store, sm: sm, risk: r, monitor: m, balance: b}
}

func (s *Scheduler) Start(ctx context.Context) {
	// Stagger initial runs so startup does not burst all upstream jobs at once.
	go s.runLoop(ctx, "monitor", 3*time.Second, func() time.Duration {
		sec := s.sm.Get().Monitor.IntervalSec
		if sec < 20 {
			sec = 20
		}
		return time.Duration(sec) * time.Second
	}, func(c context.Context) {
		if _, err := s.monitor.CheckOnce(c); err != nil {
			log.Printf("[scheduler:monitor] %v", err)
		}
	})

	go s.runLoop(ctx, "risk", 15*time.Second, func() time.Duration {
		sec := s.sm.Get().Risk.ScanIntervalSec
		if sec < 30 {
			sec = 30
		}
		return time.Duration(sec) * time.Second
	}, func(c context.Context) {
		n, err := s.risk.ScanOnce(c)
		if err != nil {
			log.Printf("[scheduler:risk] %v", err)
		} else if n > 0 {
			log.Printf("[scheduler:risk] evaluated %d users", n)
		}
	})

	go s.runLoop(ctx, "balance", 30*time.Second, func() time.Duration {
		min := s.sm.Get().Balance.IntervalMin
		if min < 5 {
			min = 5
		}
		return time.Duration(min) * time.Minute
	}, func(c context.Context) {
		n, err := s.balance.CheckOnce(c)
		if err != nil {
			log.Printf("[scheduler:balance] %v", err)
		} else if n > 0 {
			log.Printf("[scheduler:balance] updated %d channels", n)
		}
	})

	// Daily data retention cleanup (keep 90 days of snapshots & alerts).
	go s.runLoop(ctx, "cleanup", 45*time.Second, func() time.Duration {
		return 24 * time.Hour
	}, func(_ context.Context) {
		cutoff := time.Now().Unix() - 90*86400
		_, _ = s.store.DB.Exec(`DELETE FROM monitor_snapshots WHERE checked_at < ?`, cutoff)
		_, _ = s.store.DB.Exec(`DELETE FROM channel_balance_snapshots WHERE checked_at < ?`, cutoff)
		_, _ = s.store.DB.Exec(`DELETE FROM alerts WHERE created_at < ?`, cutoff)
	})
}

func (s *Scheduler) runLoop(ctx context.Context, name string, startDelay time.Duration, intervalFn func() time.Duration, job func(context.Context)) {
	// Small staggered startup delay so HTTP server starts immediately.
	select {
	case <-ctx.Done():
		return
	case <-time.After(startDelay):
	}

	for {
		jobCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		job(jobCtx)
		cancel()

		wait := intervalFn()
		select {
		case <-ctx.Done():
			log.Printf("[scheduler:%s] stopped", name)
			return
		case <-time.After(wait):
		}
	}
}
