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

type logOther struct {
	FRT       float64 `json:"frt"`
	AdminInfo struct {
		UseChannel []any `json:"use_channel"`
	} `json:"admin_info"`
	StreamStatus *struct {
		Status         string `json:"status"`
		EndReason      string `json:"end_reason"`
		ResponseStatus string `json:"response_status"`
		EndError       string `json:"end_error"`
	} `json:"stream_status"`
}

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

	s.analyzeLogs(consumeLogs, errorLogs, cfg, snap)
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
	rows, err := s.store.DB.Query(`
		SELECT total_requests, failed_requests, fallback_requests, stalled_requests, p95_frt_ms, detail_json
		FROM monitor_snapshots
		WHERE gateway_ok = 1 AND checked_at >= ? AND checked_at <= ?
		ORDER BY checked_at DESC`, since, until)
	if err != nil {
		return nil, true
	}
	defer rows.Close()

	agg := &Snapshot{CheckedAt: until, GatewayOK: true}
	modelMap := make(map[string]*ModelStat)
	degraded := false

	for rows.Next() {
		var total, failed, fb, stalled int
		var p95 float64
		var detailJSON string
		if err := rows.Scan(&total, &failed, &fb, &stalled, &p95, &detailJSON); err != nil {
			continue
		}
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
		return nil, true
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
	agg.Detail.Models = models
	return agg, degraded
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
	type reqOutcome struct {
		model    string
		failed   bool
		fallback bool
		stalled  bool
		frtMs    float64
		errText  string
	}

	byReq := make(map[string]*reqOutcome, len(consume)+len(errs))
	keyOf := func(l newapi.UsageLog, prefix string) string {
		if l.RequestID != "" {
			return l.RequestID
		}
		return fmt.Sprintf("%s-%d", prefix, l.ID)
	}

	for _, l := range consume {
		k := keyOf(l, "c")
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
		if existing, ok := byReq[k]; ok {
			if !existing.failed {
				// Consume succeeded for this request_id despite an earlier attempt error; do not
				// infer cross-channel fallback without distinct-channel evidence in use_channel.
				continue
			}
			if existing.errText == "" {
				// Preserve existing terminal stream/stall/frt facts; only enrich error text if missing.
				existing.errText = fmt.Sprintf("[%s] %s", l.ModelName, truncate(l.Content, 160))
			}
			continue
		}
		byReq[k] = &reqOutcome{
			model:   l.ModelName,
			failed:  true,
			errText: fmt.Sprintf("[%s] %s", l.ModelName, truncate(l.Content, 160)),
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
