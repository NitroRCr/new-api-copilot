<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { api, fmtTime, notify } from '../api'

const snapshots = ref<any[]>([])
const windowSummary = ref<any>(null)
const loading = ref(false)
const checking = ref(false)

const windowLabel = computed(() => {
  const sec = windowSummary.value?.window_sec || 300
  if (sec % 60 === 0) return `${sec / 60} 分钟`
  return `${sec} 秒`
})

async function load() {
  loading.value = true
  try {
    const res = await api('/api/monitor/snapshots?limit=40')
    snapshots.value = res.items || []
    windowSummary.value = res.window || null
  } catch (e: any) {
    notify('加载监控数据失败: ' + e.message)
  } finally {
    loading.value = false
  }
}

async function checkNow() {
  checking.value = true
  try {
    await api('/api/monitor/check', { method: 'POST' })
    notify('已采集最新监控快照')
    await load()
  } catch (e: any) {
    notify('采集失败: ' + e.message)
  } finally {
    checking.value = false
  }
}

onMounted(load)
</script>

<template>
  <div>
    <div class="page-header">
      <div>
        <h1 class="page-title">异常与系统监控</h1>
        <p class="page-sub">按用户最终响应结果判定异常（Fallback 成功不计入失败，卡死 client_gone 计入异常）</p>
      </div>
      <button class="m3-btn m3-btn-filled" @click="checkNow" :disabled="checking">
        <span class="ms">monitoring</span>{{ checking ? '采集中...' : '立即检测' }}
      </button>
    </div>

    <div v-if="windowSummary" class="grid-2" style="margin-bottom: 16px">
      <div class="m3-card">
        <h2 class="m3-card-title">
          <span>近 {{ windowLabel }} 滚动窗口按模型统计</span>
          <span style="display: flex; gap: 6px; align-items: center">
            <span class="m3-chip" v-if="windowSummary.slice_count > 0">
              {{ windowSummary.total_requests }} 次 · 失败率 {{ (windowSummary.error_rate * 100).toFixed(1) }}%
            </span>
            <span v-if="windowSummary.detail?.degraded" class="m3-chip m3-chip-warn" :title="windowSummary.detail?.degraded_msg">
              数据降级
            </span>
          </span>
        </h2>
        <div v-if="windowSummary.detail?.degraded" class="muted" style="font-size: 12px; margin-bottom: 10px">
          {{ windowSummary.detail.degraded_msg }}
        </div>
        <div v-if="!windowSummary.detail?.models?.length" class="empty-state">近 {{ windowLabel }} 暂无请求</div>
        <div v-else class="m3-table-wrap">
          <table class="m3-table">
            <thead>
              <tr>
                <th>模型</th>
                <th>总计</th>
                <th>失败</th>
                <th>卡死</th>
                <th>Fallback</th>
                <th>失败率</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="m in windowSummary.detail.models" :key="m.model">
                <td class="mono">{{ m.model }}</td>
                <td>{{ m.total }}</td>
                <td>{{ m.failed }}</td>
                <td>{{ m.stalled }}</td>
                <td>{{ m.fallback }}</td>
                <td>
                  <span class="m3-chip" :class="m.error_rate >= 0.35 ? 'm3-chip-err' : m.error_rate > 0.1 ? 'm3-chip-warn' : 'm3-chip-ok'">
                    {{ (m.error_rate * 100).toFixed(1) }}%
                  </span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div class="m3-card">
        <h2 class="m3-card-title"><span>近 {{ windowLabel }} 代表性错误样本</span></h2>
        <div v-if="!windowSummary.detail?.sample_errors?.length" class="empty-state">当前窗口无错误样本</div>
        <ul v-else style="margin: 0; padding-left: 18px; display: flex; flex-direction: column; gap: 6px">
          <li v-for="(err, idx) in windowSummary.detail.sample_errors" :key="idx" class="mono">{{ err }}</li>
        </ul>
      </div>
    </div>

    <div class="m3-card">
      <h2 class="m3-card-title"><span>历史检测快照</span></h2>
      <div v-if="snapshots.length === 0" class="empty-state">{{ loading ? '加载中...' : '暂无快照' }}</div>
      <div v-else class="m3-table-wrap">
        <table class="m3-table">
          <thead>
            <tr>
              <th>时间</th>
              <th>网关</th>
              <th>请求数</th>
              <th>失败 / 卡死</th>
              <th>Fallback</th>
              <th>失败率</th>
              <th>P95 FRT</th>
              <th>CPU / 内存 / 磁盘</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="s in snapshots" :key="s.id">
              <td class="muted">{{ fmtTime(s.checked_at) }}</td>
              <td>
                <span class="m3-chip" :class="s.gateway_ok ? 'm3-chip-ok' : 'm3-chip-err'">
                  {{ s.gateway_ok ? 'OK' : 'DOWN' }}
                </span>
              </td>
              <td>{{ s.total_requests }}</td>
              <td>{{ s.failed_requests }} / {{ s.stalled_requests }}</td>
              <td>{{ s.fallback_requests }}</td>
              <td>{{ (s.error_rate * 100).toFixed(1) }}%</td>
              <td>{{ s.p95_frt_ms }} ms</td>
              <td class="mono">{{ s.cpu_percent.toFixed(0) }}% / {{ s.mem_percent.toFixed(0) }}% / {{ s.disk_percent.toFixed(0) }}%</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</template>
