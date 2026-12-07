<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { api, fmtTime, notify } from '../api'

const loading = ref(true)
const data = ref<any>(null)
const alerts = ref<any[]>([])

const windowLabel = computed(() => {
  const sec = data.value?.window_monitor?.window_sec || 300
  if (sec % 60 === 0) return `${sec / 60} 分钟`
  return `${sec} 秒`
})

async function load() {
  loading.value = true
  try {
    const [ov, al] = await Promise.all([api('/api/overview'), api('/api/alerts')])
    data.value = ov
    alerts.value = (al.items || []).slice(0, 8)
  } catch (e: any) {
    notify('加载总览失败: ' + e.message)
  } finally {
    loading.value = false
  }
}

async function resolveAlert(id: number) {
  try {
    await api(`/api/alerts/${id}/resolve`, { method: 'POST' })
    notify('已标记解决')
    await load()
  } catch (e: any) {
    notify(e.message)
  }
}

onMounted(load)
</script>

<template>
  <div>
    <div class="page-header">
      <div>
        <h1 class="page-title">运行总览</h1>
        <p class="page-sub">网关健康度、智能风控、上游余额与最新告警一览</p>
      </div>
      <div style="display: flex; gap: 8px; align-items: center">
        <span v-if="data?.dry_run" class="m3-chip m3-chip-warn">风控观察模式 (Dry-Run)</span>
        <button class="m3-btn m3-btn-tonal" @click="load" :disabled="loading">
          <span class="ms">refresh</span>刷新
        </button>
      </div>
    </div>

    <div v-if="data && !data.configured" class="m3-card" style="margin-bottom: 16px; border-color: var(--md-sys-color-warning)">
      <strong>尚未配置 new-api 连接：</strong>请前往「系统设置」填入 new-api Base URL 与管理员 Access Token。
    </div>

    <div v-if="data" class="grid-4" style="margin-bottom: 16px">
      <div class="m3-card-filled">
        <div class="metric-label">网关存活状态</div>
        <div class="metric-value">
          <span v-if="data.latest_monitor?.gateway_ok" style="color: var(--md-sys-color-primary)">正常</span>
          <span v-else-if="data.latest_monitor" style="color: var(--md-sys-color-error)">异常</span>
          <span v-else class="muted">未检测</span>
        </div>
        <div class="muted" style="font-size: 12px">
          最近检测：{{ fmtTime(data.latest_monitor?.checked_at) }}
        </div>
      </div>

      <div class="m3-card-filled">
        <div class="metric-label">近 {{ windowLabel }} 请求失败率</div>
        <div class="metric-value">
          {{ data.window_monitor && data.window_monitor.slice_count > 0 ? (data.window_monitor.error_rate * 100).toFixed(1) + '%' : '-' }}
        </div>
        <div class="muted" style="font-size: 12px">
          总计 {{ data.window_monitor?.total_requests ?? 0 }} · 失败 {{ data.window_monitor?.failed_requests ?? 0 }} · 卡死 {{ data.window_monitor?.stalled_requests ?? 0 }}
        </div>
      </div>

      <div class="m3-card-filled">
        <div class="metric-label">风控待复核 / 已处置</div>
        <div class="metric-value">{{ data.risk_review_count }} / {{ data.risk_acted_count }}</div>
        <div class="muted" style="font-size: 12px">点击左侧「智能风控」处理待复核账号</div>
      </div>

      <div class="m3-card-filled">
        <div class="metric-label">上游低余额渠道</div>
        <div class="metric-value">
          <span :style="{ color: data.low_channels > 0 ? 'var(--md-sys-color-error)' : 'var(--md-sys-color-primary)' }">
            {{ data.low_channels }}
          </span>
          <span class="muted" style="font-size: 16px"> / {{ data.total_channels }}</span>
        </div>
        <div class="muted" style="font-size: 12px">未解决告警：{{ data.open_alerts }} 条</div>
      </div>
    </div>

    <div class="grid-2">
      <div class="m3-card">
        <h2 class="m3-card-title">
          <span>宿主机与网关资源</span>
          <span class="m3-chip">{{ data?.latest_monitor?.detail?.host_source || 'none' }}</span>
        </h2>
        <div v-if="data?.latest_monitor" style="display: flex; flex-direction: column; gap: 12px">
          <div v-for="item in [
            { label: 'CPU 使用率', val: data.latest_monitor.cpu_percent },
            { label: '内存使用率', val: data.latest_monitor.mem_percent },
            { label: '磁盘使用率', val: data.latest_monitor.disk_percent },
          ]" :key="item.label">
            <div style="display: flex; justify-content: space-between; font-size: 13px; margin-bottom: 4px">
              <span>{{ item.label }}</span>
              <strong>{{ item.val.toFixed(1) }}%</strong>
            </div>
            <div class="bar-bg">
              <div
                class="bar-fill"
                :style="{
                  width: Math.min(item.val, 100) + '%',
                  background: item.val >= 85 ? 'var(--md-sys-color-error)' : 'var(--md-sys-color-primary)',
                }"
              />
            </div>
          </div>
          <div class="muted" style="font-size: 12px">
            P95 首字延迟：{{ data.latest_monitor.p95_frt_ms }} ms · Goroutines：{{ data.latest_monitor.goroutines }}
          </div>
        </div>
        <div v-else class="empty-state">暂无监控快照</div>
      </div>

      <div class="m3-card">
        <h2 class="m3-card-title"><span>最近告警</span></h2>
        <div v-if="alerts.length === 0" class="empty-state">暂无告警记录</div>
        <div v-else style="display: flex; flex-direction: column; gap: 10px">
          <div v-for="a in alerts" :key="a.id" class="alert-row">
            <div style="flex: 1">
              <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap">
                <span
                  class="m3-chip"
                  :class="a.severity === 'critical' ? 'm3-chip-err' : a.severity === 'warning' ? 'm3-chip-warn' : ''"
                >
                  {{ a.severity }}
                </span>
                <strong>{{ a.title }}</strong>
                <span class="muted" style="font-size: 12px">{{ fmtTime(a.created_at) }}</span>
              </div>
              <div class="muted" style="font-size: 12px; margin-top: 4px; white-space: pre-line">{{ a.body }}</div>
            </div>
            <button
              v-if="a.status === 'open'"
              class="m3-btn m3-btn-sm m3-btn-outlined"
              @click="resolveAlert(a.id)"
            >
              解决
            </button>
            <span v-else class="m3-chip m3-chip-ok">已解决</span>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.bar-bg {
  height: 8px;
  border-radius: 99px;
  background: var(--md-sys-color-surface-container-highest);
  overflow: hidden;
}
.bar-fill {
  height: 100%;
  border-radius: 99px;
  transition: width 0.3s ease;
}
.alert-row {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  padding: 10px 12px;
  border-radius: var(--md-shape-md);
  background: var(--md-sys-color-surface-container-low);
}
</style>
