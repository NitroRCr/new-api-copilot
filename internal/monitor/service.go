package monitor

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"

	"new-api-copilot/internal/db"
	"new-api-copilot/internal/llm"
	"new-api-copilot/internal/newapi"
	"new-api-copilot/internal/notify"
	"new-api-copilot/internal/settings"
)

type Service struct {
	store  *db.Store
	sm     *settings.Manager
	api    *newapi.Client
	llm    *llm.Client
	notify *notify.Service
}

func NewService(store *db.Store, sm *settings.Manager, api *newapi.Client, llmClient *llm.Client, notifier *notify.Service) *Service {
	return &Service{store: store, sm: sm, api: api, llm: llmClient, notify: notifier}
}

type ModelStat struct {
	Model    string  `json:"model"`
	Total    int     `json:"total"`
	Failed   int     `json:"failed"`
	Fallback int     `json:"fallback"`
	Stalled  int     `json:"stalled"`
	ErrRate  float64 `json:"error_rate"`
}

type SnapshotDetail struct {
	Models       []ModelStat             `json:"models"`
	SampleErrors []string                `json:"sample_errors"`
	Instances    []newapi.SystemInstance `json:"instances,omitempty"`
	HostSource   string                  `json:"host_source"` // host | new_api | none
	Degraded     bool                    `json:"degraded"`
	DegradedMsg  string                  `json:"degraded_msg,omitempty"`
}

// WindowSummary represents the sliding-window (default 5 minutes) aggregated monitor stats
// shared by alerting and UI display.
type WindowSummary struct {
	WindowSec        int            `json:"window_sec"`
	SliceCount       int            `json:"slice_count"`
	FromAt           int64          `json:"from_at"`
	ToAt             int64          `json:"to_at"`
	TotalRequests    int            `json:"total_requests"`
	FailedRequests   int            `json:"failed_requests"`
	FallbackRequests int            `json:"fallback_requests"`
	StalledRequests  int            `json:"stalled_requests"`
	ErrorRate        float64        `json:"error_rate"`
	P95FRTMs         float64        `json:"p95_frt_ms"`
	Detail           SnapshotDetail `json:"detail"`
}

type Snapshot struct {
	ID               int64          `json:"id"`
	CheckedAt        int64          `json:"checked_at"`
	GatewayOK        bool           `json:"gateway_ok"`
	TotalRequests    int            `json:"total_requests"`
	FailedRequests   int            `json:"failed_requests"`
	FallbackRequests int            `json:"fallback_requests"`
	StalledRequests  int            `json:"stalled_requests"`
	ErrorRate        float64        `json:"error_rate"`
	P95FRTMs         float64        `json:"p95_frt_ms"`
	CPUPercent       float64        `json:"cpu_percent"`
	MemPercent       float64        `json:"mem_percent"`
	DiskPercent      float64        `json:"disk_percent"`
	Goroutines       int            `json:"goroutines"`
	Detail           SnapshotDetail `json:"detail"`
}

type policyEvent struct {
	Decision struct {
		Action string `json:"action"`
		Reason string `json:"reason"`
		Source string `json:"source"`
	} `json:"decision"`
}

type logOther struct {
	FRT       float64 `json:"frt"`
	AdminInfo struct {
		UseChannel    []any         `json:"use_channel"`
		RequestPolicy []policyEvent `json:"request_policy"`
	} `json:"admin_info"`
	StreamStatus *struct {
		Status         string `json:"status"`
		EndReason      string `json:"end_reason"`
		ResponseStatus string `json:"response_status"`
		EndError       string `json:"end_error"`
	} `json:"stream_status"`
}

type pendingError struct {
	RequestID   string
	ModelName   string
	ErrText     string
	FirstSeenAt int64
	LastSeenAt  int64
}

// pendingRetryGraceSec is how long an in-flight retry/fallback error waits for a terminal
// consume or stop log before being promoted to a confirmed failure (covers edge cases such
// as retry -> getChannel no-available-channel where new-api stops without another error log).
const pendingRetryGraceSec int64 = 120

func (s *Service) CheckOnce(ctx context.Context) (*Snapshot, error) {
	cfg := s.sm.Get().Monitor
	if !cfg.Enabled {
		return nil, nil
	}

	api := s.api.Pin()
	now := time.Now().Unix()
	snap := &Snapshot{CheckedAt: now}

	// 1. Hardware metrics first (independent of new-api liveness).
	hostHasCPU, hostHasMem, hostHasDisk := s.collectHardware(ctx, cfg, snap)

	if !api.Configured() {
		s.evaluateHardwareAlerts(cfg, snap, hostHasCPU, hostHasMem, hostHasDisk)
		return snap, s.saveSnapshot(snap)
	}

	// 2. Gateway liveness probe.
	if err := api.PingStatus(ctx); err != nil {
		snap.GatewayOK = false
		snap.Detail.Degraded = true
		snap.Detail.DegradedMsg = "gateway unreachable"
		snap.Detail.SampleErrors = append(snap.Detail.SampleErrors, "gateway ping failed: "+err.Error())
		_, _, _ = s.notify.Emit(notify.AlertInput{
			Category: "monitor",
			DedupKey: "gateway_down",
			Severity: "critical",
			Title:    "new-api 网关不可达",
			Body:     fmt.Sprintf("探测 /api/status 失败：%v\n宿主机状态：CPU %.1f%% | 内存 %.1f%% | 磁盘 %.1f%%", err, snap.CPUPercent, snap.MemPercent, snap.DiskPercent),
		})
		s.evaluateHardwareAlerts(cfg, snap, hostHasCPU, hostHasMem, hostHasDisk)
		return snap, s.saveSnapshot(snap)
	}
	snap.GatewayOK = true

	// 3. Supplement with new-api performance stats & cluster instances.
	if stats, err := api.GetPerformanceStats(ctx); err == nil {
		snap.Goroutines = stats.MemoryStats.NumGoroutine
		if !hostHasDisk && stats.DiskSpaceInfo.UsedPercent > 0 {
			snap.DiskPercent = round1(stats.DiskSpaceInfo.UsedPercent)
			hostHasDisk = true
			if snap.Detail.HostSource == "none" {
				snap.Detail.HostSource = "new_api"
			}
		}
	}
	if instances, err := api.ListSystemInstances(ctx); err == nil {
		snap.Detail.Instances = instances
	}

	// Always evaluate hardware alerts regardless of log-fetch status.
	s.evaluateHardwareAlerts(cfg, snap, hostHasCPU, hostHasMem, hostHasDisk)

	// 4. Incremental slice fetch: pull only logs since last successful check (bounded to 60..WindowSec),
	// then aggregate recent slices locally across WindowSec so high-RPM gateways stay within 1-2 pages per poll.
	windowSec := int64(cfg.WindowSec)
	if windowSec <= 0 {
		windowSec = 300
	}
	intervalSec := int64(cfg.IntervalSec)
	if intervalSec < 20 {
		intervalSec = 60
	}
	startTs := s.nextSliceStart(now, intervalSec, windowSec)
	if startTs > now {
		startTs = now
	}

	consumeLogs, consumeTrunc, err := api.ListLogsBounded(ctx, newapi.LogQuery{
		Type:           newapi.LogTypeConsume,
		StartTimestamp: startTs,
		EndTimestamp:   now,
	}, 10)
	if err != nil {
		snap.Detail.Degraded = true
		snap.Detail.DegradedMsg = "consume logs fetch failed: " + err.Error()
		_ = s.saveSnapshot(snap)
		return snap, err
	}
	errorLogs, errTrunc, err := api.ListLogsBounded(ctx, newapi.LogQuery{
		Type:           newapi.LogTypeError,
		StartTimestamp: startTs,
		EndTimestamp:   now,
	}, 10)
	if err != nil {
		snap.Detail.Degraded = true
		snap.Detail.DegradedMsg = "error logs fetch failed: " + err.Error()
		_ = s.saveSnapshot(snap)
		return snap, err
	}
	if consumeTrunc || errTrunc {
		snap.Detail.Degraded = true
		snap.Detail.DegradedMsg = "log slice truncated at 1000 rows; request alerts suppressed for incomplete slice"
	}

	s.analyzeLogsAt(consumeLogs, errorLogs, cfg, snap, now)
	if err := s.saveSnapshot(snap); err != nil {
		return snap, err
	}
	if !snap.Detail.Degraded {
		agg, aggDegraded := s.aggregateWindow(now-windowSec, now)
		if !aggDegraded {
			s.evaluateRequestAlerts(ctx, cfg, agg)
		}
	}

	return snap, nil
}

// GetWindowSummary returns the current sliding-window (cfg.WindowSec, default 5 minutes)
// aggregated monitor stats for UI display, matching the alerting window.
func (s *Service) GetWindowSummary() *WindowSummary {
	windowSec := 300
	if s.sm != nil {
		if ws := s.sm.Get().Monitor.WindowSec; ws > 0 {
			windowSec = ws
		}
	}
	var anchor int64
	_ = s.store.DB.QueryRow(`SELECT COALESCE(MAX(checked_at), 0) FROM monitor_snapshots WHERE gateway_ok = 1`).Scan(&anchor)
	now := time.Now().Unix()
	if anchor <= 0 {
		return &WindowSummary{
			WindowSec: windowSec,
			FromAt:    now - int64(windowSec),
			ToAt:      now,
			Detail: SnapshotDetail{
				Models:       []ModelStat{},
				SampleErrors: []string{},
			},
		}
	}
	// If the latest snapshot is older than the window, still anchor to now so stale stats age out naturally.
	until := now
	if anchor > until {
		until = anchor
	}
	since := until - int64(windowSec)
	agg, degraded, sliceCount := s.aggregateWindowWithMeta(since, until)
	if agg == nil {
		return &WindowSummary{
			WindowSec: windowSec,
			FromAt:    since,
			ToAt:      until,
			Detail: SnapshotDetail{
				Models:       []ModelStat{},
				SampleErrors: []string{},
				Degraded:     true,
				DegradedMsg:  "window aggregation failed",
			},
		}
	}
	if degraded {
		agg.Detail.Degraded = true
		if agg.Detail.DegradedMsg == "" {
			agg.Detail.DegradedMsg = "窗口内存在降级或截断切片，统计可能不完整"
		}
	}
	return &WindowSummary{
		WindowSec:        windowSec,
		SliceCount:       sliceCount,
		FromAt:           since,
		ToAt:             until,
		TotalRequests:    agg.TotalRequests,
		FailedRequests:   agg.FailedRequests,
		FallbackRequests: agg.FallbackRequests,
		StalledRequests:  agg.StalledRequests,
		ErrorRate:        agg.ErrorRate,
		P95FRTMs:         agg.P95FRTMs,
		Detail:           agg.Detail,
	}
}

// nextSliceStart returns last_checked_at+1 for contiguous non-overlapping slices, capped to [now-windowSec, now].
func (s *Service) nextSliceStart(now, intervalSec, windowSec int64) int64 {
	var lastChecked int64
	_ = s.store.DB.QueryRow(`SELECT COALESCE(MAX(checked_at), 0) FROM monitor_snapshots WHERE gateway_ok = 1`).Scan(&lastChecked)
	if lastChecked <= 0 {
		sliceSec := intervalSec
		if sliceSec > windowSec {
			sliceSec = windowSec
		}
		return now - sliceSec + 1
	}
	start := lastChecked + 1
	if now-start+1 > windowSec {
		start = now - windowSec + 1
	}
	return start
}

// aggregateWindow combines all saved slices within [since, until] into one sliding-window Snapshot for alerting.
func (s *Service) aggregateWindow(since, until int64) (*Snapshot, bool) {
	agg, degraded, _ := s.aggregateWindowWithMeta(since, until)
	return agg, degraded
}

func (s *Service) aggregateWindowWithMeta(since, until int64) (*Snapshot, bool, int) {
	rows, err := s.store.DB.Query(`
		SELECT total_requests, failed_requests, fallback_requests, stalled_requests, p95_frt_ms, detail_json
		FROM monitor_snapshots
		WHERE gateway_ok = 1 AND checked_at >= ? AND checked_at <= ?
		ORDER BY checked_at DESC`, since, until)
	if err != nil {
		return nil, true, 0
	}
	defer rows.Close()

	agg := &Snapshot{CheckedAt: until, GatewayOK: true}
	modelMap := make(map[string]*ModelStat)
	degraded := false
	degradedMsg := ""
	sliceCount := 0

	for rows.Next() {
		var total, failed, fb, stalled int
		var p95 float64
		var detailJSON string
		if err := rows.Scan(&total, &failed, &fb, &stalled, &p95, &detailJSON); err != nil {
			continue
		}
		sliceCount++
		agg.TotalRequests += total
		agg.FailedRequests += failed
		agg.FallbackRequests += fb
		agg.StalledRequests += stalled
		if p95 > agg.P95FRTMs {
			agg.P95FRTMs = p95
		}
		var d SnapshotDetail
		if json.Unmarshal([]byte(detailJSON), &d) == nil {
			if d.Degraded {
				degraded = true
				if degradedMsg == "" && d.DegradedMsg != "" {
					degradedMsg = d.DegradedMsg
				}
			}
			for _, m := range d.Models {
				ms, ok := modelMap[m.Model]
				if !ok {
					ms = &ModelStat{Model: m.Model}
					modelMap[m.Model] = ms
				}
				ms.Total += m.Total
				ms.Failed += m.Failed
				ms.Fallback += m.Fallback
				ms.Stalled += m.Stalled
			}
			for _, se := range d.SampleErrors {
				if len(agg.Detail.SampleErrors) < 10 {
					agg.Detail.SampleErrors = append(agg.Detail.SampleErrors, se)
				}
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, true, 0
	}

	if agg.TotalRequests > 0 {
		agg.ErrorRate = math.Round(float64(agg.FailedRequests)/float64(agg.TotalRequests)*10000) / 10000
	}
	models := make([]ModelStat, 0, len(modelMap))
	for _, ms := range modelMap {
		if ms.Total > 0 {
			ms.ErrRate = math.Round(float64(ms.Failed)/float64(ms.Total)*10000) / 10000
		}
		models = append(models, *ms)
	}
	sort.Slice(models, func(i, j int) bool {
		if models[i].Failed != models[j].Failed {
			return models[i].Failed > models[j].Failed
		}
		if models[i].ErrRate != models[j].ErrRate {
			return models[i].ErrRate > models[j].ErrRate
		}
		return models[i].Total > models[j].Total
	})
	agg.Detail.Models = models
	if degraded {
		agg.Detail.Degraded = true
		agg.Detail.DegradedMsg = degradedMsg
	}
	return agg, degraded, sliceCount
}

func (s *Service) collectHardware(ctx context.Context, cfg settings.MonitorSettings, snap *Snapshot) (hasCPU, hasMem, hasDisk bool) {
	snap.Detail.HostSource = "none"
	if !cfg.HostMonitorEnabled {
		return false, false, false
	}
	if pcts, err := cpu.PercentWithContext(ctx, 200*time.Millisecond, false); err == nil && len(pcts) > 0 {
		snap.CPUPercent = round1(pcts[0])
		hasCPU = true
	}
	if vm, err := mem.VirtualMemoryWithContext(ctx); err == nil {
		snap.MemPercent = round1(vm.UsedPercent)
		hasMem = true
	}
	diskPath := cfg.HostDiskPath
	if diskPath == "" {
		diskPath = "/"
	}
	if du, err := disk.UsageWithContext(ctx, diskPath); err == nil {
		snap.DiskPercent = round1(du.UsedPercent)
		hasDisk = true
	}
	if hasCPU || hasMem || hasDisk {
		snap.Detail.HostSource = "host"
	}
	return hasCPU, hasMem, hasDisk
}

func (s *Service) analyzeLogs(consume, errs []newapi.UsageLog, cfg settings.MonitorSettings, snap *Snapshot) {
	s.analyzeLogsAt(consume, errs, cfg, snap, time.Now().Unix())
}

func (s *Service) analyzeLogsAt(consume, errs []newapi.UsageLog, cfg settings.MonitorSettings, snap *Snapshot, now int64) {
	type reqOutcome struct {
		model    string
		failed   bool
		fallback bool
		stalled  bool
		frtMs    float64
		errText  string
	}

	byReq := make(map[string]*reqOutcome, len(consume)+len(errs))
	resolvedReqIDs := make(map[string]struct{}, len(consume)+len(errs))
	deferredPending := make(map[string]pendingError)

	keyOf := func(l newapi.UsageLog, prefix string) string {
		if l.RequestID != "" {
			return l.RequestID
		}
		return fmt.Sprintf("%s-%d", prefix, l.ID)
	}

	for _, l := range consume {
		k := keyOf(l, "c")
		if l.RequestID != "" {
			resolvedReqIDs[l.RequestID] = struct{}{}
		}
		out := &reqOutcome{model: l.ModelName}
		var other logOther
		if l.Other != "" {
			_ = json.Unmarshal([]byte(l.Other), &other)
		}
		if other.FRT > 0 {
			out.frtMs = other.FRT
		}

		// User-facing stream failure classification.
		if other.StreamStatus != nil && other.StreamStatus.Status == "error" {
			reason := other.StreamStatus.EndReason
			switch reason {
			case "timeout", "scanner_error", "eof", "panic", "ping_fail":
				out.failed = true
				out.stalled = reason == "timeout"
				out.errText = fmt.Sprintf("[%s] stream %s: %s", l.ModelName, reason, other.StreamStatus.EndError)
			case "client_gone":
				// Distinguish stall-induced disconnect (0 completion tokens after stall threshold) from normal user stop.
				if l.CompletionTokens == 0 && l.UseTime >= cfg.ClientGoneStallSec {
					out.failed = true
					out.stalled = true
					out.errText = fmt.Sprintf("[%s] client_gone after %ds with 0 completion tokens", l.ModelName, l.UseTime)
				}
			default:
				if other.StreamStatus.ResponseStatus == "failed" {
					out.failed = true
					out.errText = fmt.Sprintf("[%s] response failed: %s", l.ModelName, other.StreamStatus.EndError)
				}
			}
		}

		// Count fallback only when request succeeded after switching across distinct channels.
		if !out.failed && distinctChannelCount(other.AdminInfo.UseChannel) > 1 {
			out.fallback = true
		}

		byReq[k] = out
	}

	for _, l := range errs {
		if isIgnorableClientError(l.Content) {
			continue
		}
		k := keyOf(l, "e")
		errText := fmt.Sprintf("[%s] %s", l.ModelName, truncate(l.Content, 160))

		if existing, ok := byReq[k]; ok {
			if !existing.failed {
				// Consume succeeded for this request_id despite an earlier attempt error; do not
				// infer cross-channel fallback without distinct-channel evidence in use_channel.
				continue
			}
			if existing.errText == "" {
				// Preserve existing terminal stream/stall/frt facts; only enrich error text if missing.
				existing.errText = errText
			}
			continue
		}

		// Check new-api's admin_info.request_policy decision on this error log:
		//   - "retry": new-api is still attempting fallback/retry; defer instead of false-positiving.
		//   - "stop":  new-api terminated retries; this is a confirmed final failure.
		//   - "":      no policy metadata (e.g. older new-api or non-relay error); preserve immediate failure
		//              unless it's explicitly a retry decision.
		action := lastPolicyAction(l.Other)
		if action == "retry" {
			if l.RequestID != "" {
				ts := l.CreatedAt
				if ts <= 0 {
					ts = now
				}
				if prev, exists := deferredPending[l.RequestID]; exists {
					if ts > prev.LastSeenAt {
						prev.LastSeenAt = ts
						prev.ErrText = errText
						if l.ModelName != "" {
							prev.ModelName = l.ModelName
						}
						deferredPending[l.RequestID] = prev
					}
				} else {
					deferredPending[l.RequestID] = pendingError{
						RequestID:   l.RequestID,
						ModelName:   l.ModelName,
						ErrText:     errText,
						FirstSeenAt: ts,
						LastSeenAt:  ts,
					}
				}
			}
			continue
		}

		// Confirmed terminal failure (action == "stop" or no retry policy metadata).
		if l.RequestID != "" {
			resolvedReqIDs[l.RequestID] = struct{}{}
			delete(deferredPending, l.RequestID)
		}
		byReq[k] = &reqOutcome{
			model:   l.ModelName,
			failed:  true,
			errText: errText,
		}
	}

	// Reconcile persisted pending retry errors across slices:
	// - Remove any request_id that now has a consume log or a terminal stop error.
	// - Upsert newly seen in-flight retry errors.
	// - Promote expired pending errors (> pendingRetryGraceSec without resolution) to confirmed failures.
	if s.store != nil && s.store.DB != nil {
		expired := s.reconcilePendingErrors(resolvedReqIDs, deferredPending, now)
		for _, pe := range expired {
			if _, exists := byReq[pe.RequestID]; exists {
				continue
			}
			byReq[pe.RequestID] = &reqOutcome{
				model:   pe.ModelName,
				failed:  true,
				errText: pe.ErrText,
			}
		}
	}

	modelMap := make(map[string]*ModelStat)
	var frts []float64
	var sampleErrs []string

	for _, r := range byReq {
		snap.TotalRequests++
		if r.failed {
			snap.FailedRequests++
			if len(sampleErrs) < 10 && r.errText != "" {
				sampleErrs = append(sampleErrs, r.errText)
			}
		}
		if r.fallback {
			snap.FallbackRequests++
		}
		if r.stalled {
			snap.StalledRequests++
		}
		if r.frtMs > 0 {
			frts = append(frts, r.frtMs)
		}

		mName := r.model
		if mName == "" {
			mName = "(unknown)"
		}
		ms, ok := modelMap[mName]
		if !ok {
			ms = &ModelStat{Model: mName}
			modelMap[mName] = ms
		}
		ms.Total++
		if r.failed {
			ms.Failed++
		}
		if r.fallback {
			ms.Fallback++
		}
		if r.stalled {
			ms.Stalled++
		}
	}

	if snap.TotalRequests > 0 {
		snap.ErrorRate = math.Round(float64(snap.FailedRequests)/float64(snap.TotalRequests)*10000) / 10000
	}
	snap.P95FRTMs = percentile(frts, 0.95)
	snap.Detail.SampleErrors = sampleErrs

	models := make([]ModelStat, 0, len(modelMap))
	for _, ms := range modelMap {
		if ms.Total > 0 {
			ms.ErrRate = math.Round(float64(ms.Failed)/float64(ms.Total)*10000) / 10000
		}
		models = append(models, *ms)
	}
	sort.Slice(models, func(i, j int) bool {
		if models[i].Failed != models[j].Failed {
			return models[i].Failed > models[j].Failed
		}
		return models[i].Total > models[j].Total
	})
	snap.Detail.Models = models
}

func (s *Service) evaluateHardwareAlerts(cfg settings.MonitorSettings, snap *Snapshot, hasCPU, hasMem, hasDisk bool) {
	if hasCPU && cfg.CPUThreshold > 0 && snap.CPUPercent >= cfg.CPUThreshold {
		_, _, _ = s.notify.Emit(notify.AlertInput{
			Category: "system",
			DedupKey: "hw_cpu",
			Severity: "warning",
			Title:    fmt.Sprintf("宿主机 CPU 使用率过高 (%.1f%%)", snap.CPUPercent),
			Body:     fmt.Sprintf("当前 CPU %.1f%%，阈值 %.1f%%。", snap.CPUPercent, cfg.CPUThreshold),
		})
	}
	if hasMem && cfg.MemoryThreshold > 0 && snap.MemPercent >= cfg.MemoryThreshold {
		_, _, _ = s.notify.Emit(notify.AlertInput{
			Category: "system",
			DedupKey: "hw_mem",
			Severity: "critical",
			Title:    fmt.Sprintf("宿主机内存使用率过高 (%.1f%%)", snap.MemPercent),
			Body:     fmt.Sprintf("当前内存 %.1f%%，阈值 %.1f%%。", snap.MemPercent, cfg.MemoryThreshold),
		})
	}
	if hasDisk && cfg.DiskThreshold > 0 && snap.DiskPercent >= cfg.DiskThreshold {
		_, _, _ = s.notify.Emit(notify.AlertInput{
			Category: "system",
			DedupKey: "hw_disk",
			Severity: "critical",
			Title:    fmt.Sprintf("磁盘使用率过高 (%.1f%%)", snap.DiskPercent),
			Body:     fmt.Sprintf("当前磁盘 %.1f%%，阈值 %.1f%%。", snap.DiskPercent, cfg.DiskThreshold),
		})
	}
}

func (s *Service) evaluateRequestAlerts(ctx context.Context, cfg settings.MonitorSettings, snap *Snapshot) {
	if snap.TotalRequests >= cfg.MinRequests && snap.ErrorRate >= cfg.ErrorRateThreshold {
		body := fmt.Sprintf(
			"近 %d 秒内共 %d 次请求，最终失败 %d 次（失败率 %.1f%%），卡死/超时 %d 次，Fallback 成功 %d 次，P95 首字延迟 %.0fms。\n\n代表性错误：\n- %s",
			cfg.WindowSec, snap.TotalRequests, snap.FailedRequests, snap.ErrorRate*100,
			snap.StalledRequests, snap.FallbackRequests, snap.P95FRTMs,
			strings.Join(snap.Detail.SampleErrors, "\n- "),
		)
		if cfg.LLMSummaryEnabled && s.llm.Configured() && len(snap.Detail.SampleErrors) > 0 {
			if summary, err := s.llm.Complete(ctx,
				"你是 AI 网关运维助手。请根据以下失败样本，用 2-3 句中文总结最可能的故障根因和建议排查方向。",
				strings.Join(snap.Detail.SampleErrors, "\n"), false); err == nil && summary != "" {
				body += "\n\n[LLM 根因摘要]\n" + summary
			}
		}
		_, _, _ = s.notify.Emit(notify.AlertInput{
			Category: "monitor",
			DedupKey: "global_error_rate",
			Severity: "critical",
			Title:    fmt.Sprintf("网关全局失败率异常 (%.1f%%)", snap.ErrorRate*100),
			Body:     body,
		})
	}

	for _, m := range snap.Detail.Models {
		if m.Total >= cfg.ModelMinRequests && m.ErrRate >= cfg.ModelErrorRateThresh {
			_, _, _ = s.notify.Emit(notify.AlertInput{
				Category: "monitor",
				DedupKey: "model_error:" + m.Model,
				Severity: "warning",
				Title:    fmt.Sprintf("模型 %s 失败率异常 (%.1f%%)", m.Model, m.ErrRate*100),
				Body:     fmt.Sprintf("近 %d 秒内模型 %s 请求 %d 次，失败 %d 次，卡死 %d 次。", cfg.WindowSec, m.Model, m.Total, m.Failed, m.Stalled),
			})
		}
	}

	if cfg.P95FRTThresholdMs > 0 && snap.TotalRequests >= cfg.MinRequests && snap.P95FRTMs >= cfg.P95FRTThresholdMs {
		_, _, _ = s.notify.Emit(notify.AlertInput{
			Category: "monitor",
			DedupKey: "high_p95_frt",
			Severity: "warning",
			Title:    fmt.Sprintf("首字延迟 P95 过高 (%.0fms)", snap.P95FRTMs),
			Body:     fmt.Sprintf("当前 P95 首字延迟 %.0fms，已超过阈值 %.0fms。", snap.P95FRTMs, cfg.P95FRTThresholdMs),
		})
	}
}

func (s *Service) saveSnapshot(snap *Snapshot) error {
	detailJSON, _ := json.Marshal(snap.Detail)
	gw := 0
	if snap.GatewayOK {
		gw = 1
	}
	res, err := s.store.DB.Exec(`
		INSERT INTO monitor_snapshots(
			checked_at, gateway_ok, total_requests, failed_requests, fallback_requests,
			stalled_requests, error_rate, p95_frt_ms, cpu_percent, mem_percent,
			disk_percent, goroutines, detail_json
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		snap.CheckedAt, gw, snap.TotalRequests, snap.FailedRequests, snap.FallbackRequests,
		snap.StalledRequests, snap.ErrorRate, snap.P95FRTMs, snap.CPUPercent, snap.MemPercent,
		snap.DiskPercent, snap.Goroutines, string(detailJSON),
	)
	if err != nil {
		return err
	}
	snap.ID, _ = res.LastInsertId()
	return nil
}

func distinctChannelCount(channels []any) int {
	seen := make(map[string]struct{}, len(channels))
	for _, ch := range channels {
		s := strings.TrimSpace(fmt.Sprint(ch))
		if s != "" {
			seen[s] = struct{}{}
		}
	}
	return len(seen)
}

func lastPolicyAction(rawOther string) string {
	if rawOther == "" {
		return ""
	}
	var other logOther
	if err := json.Unmarshal([]byte(rawOther), &other); err != nil {
		return ""
	}
	events := other.AdminInfo.RequestPolicy
	if len(events) == 0 {
		return ""
	}
	return strings.TrimSpace(events[len(events)-1].Decision.Action)
}

func (s *Service) reconcilePendingErrors(resolved map[string]struct{}, deferred map[string]pendingError, now int64) []pendingError {
	for reqID := range resolved {
		_, _ = s.store.DB.Exec(`DELETE FROM monitor_pending_errors WHERE request_id = ?`, reqID)
	}
	for _, pe := range deferred {
		if _, isResolved := resolved[pe.RequestID]; isResolved {
			continue
		}
		_, _ = s.store.DB.Exec(`
			INSERT INTO monitor_pending_errors(request_id, model_name, err_text, first_seen_at, last_seen_at)
			VALUES(?, ?, ?, ?, ?)
			ON CONFLICT(request_id) DO UPDATE SET
				model_name = CASE WHEN excluded.model_name != '' THEN excluded.model_name ELSE monitor_pending_errors.model_name END,
				err_text = CASE WHEN excluded.err_text != '' THEN excluded.err_text ELSE monitor_pending_errors.err_text END,
				last_seen_at = MAX(monitor_pending_errors.last_seen_at, excluded.last_seen_at)`,
			pe.RequestID, pe.ModelName, pe.ErrText, pe.FirstSeenAt, pe.LastSeenAt,
		)
	}

	cutoff := now - pendingRetryGraceSec
	rows, err := s.store.DB.Query(`
		SELECT request_id, model_name, err_text, first_seen_at, last_seen_at
		FROM monitor_pending_errors
		WHERE last_seen_at <= ?`, cutoff)
	if err != nil {
		return nil
	}
	defer rows.Close()

	var expired []pendingError
	for rows.Next() {
		var pe pendingError
		if rows.Scan(&pe.RequestID, &pe.ModelName, &pe.ErrText, &pe.FirstSeenAt, &pe.LastSeenAt) == nil {
			expired = append(expired, pe)
		}
	}
	if len(expired) > 0 {
		_, _ = s.store.DB.Exec(`DELETE FROM monitor_pending_errors WHERE last_seen_at <= ?`, cutoff)
	}
	return expired
}

// Only filter unambiguous end-user billing/prompt errors; never suppress upstream 429 or channel key failures.
func isIgnorableClientError(content string) bool {
	low := strings.ToLower(content)
	for _, kw := range []string{
		"insufficient_user_quota",
		"context_length_exceeded",
		"model_not_found",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func percentile(vals []float64, p float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	sort.Float64s(vals)
	idx := int(math.Ceil(p*float64(len(vals)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(vals) {
		idx = len(vals) - 1
	}
	return math.Round(vals[idx]*10) / 10
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
