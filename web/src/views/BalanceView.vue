<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { api, fmtTime, notify } from '../api'

const channels = ref<any[]>([])
const loading = ref(false)
const checking = ref(false)
const editing = ref<any>(null)

async function load() {
  loading.value = true
  try {
    const res = await api('/api/balance/channels')
    channels.value = res.items || []
  } catch (e: any) {
    notify('加载渠道余额失败: ' + e.message)
  } finally {
    loading.value = false
  }
}

async function checkNow() {
  checking.value = true
  try {
    const res = await api('/api/balance/check', { method: 'POST' })
    notify(`余额检测完成，共更新 ${res.checked} 个渠道`)
    await load()
  } catch (e: any) {
    notify('检测失败: ' + e.message)
  } finally {
    checking.value = false
  }
}

function openEdit(ch: any) {
  editing.value = { ...ch.config }
}

async function saveConfig() {
  if (!editing.value) return
  try {
    await api(`/api/balance/channels/${editing.value.channel_id}`, {
      method: 'PUT',
      body: JSON.stringify(editing.value),
    })
    notify('渠道阈值已保存')
    editing.value = null
    await load()
  } catch (e: any) {
    notify('保存失败: ' + e.message)
  }
}

function sparklinePoints(history: any[]): string {
  if (!history || history.length < 2) return ''
  const vals = history.map((h) => h.balance)
  const min = Math.min(...vals)
  const max = Math.max(...vals)
  const span = max - min || 1
  return vals
    .map((v, i) => {
      const x = (i / (vals.length - 1)) * 120
      const y = 26 - ((v - min) / span) * 22
      return `${x.toFixed(1)},${y.toFixed(1)}`
    })
    .join(' ')
}

onMounted(load)
</script>

<template>
  <div>
    <div class="page-header">
      <div>
        <h1 class="page-title">上游余额监控</h1>
        <p class="page-sub">自动追踪余额快照与小时消耗速率，支持静态余额与动态预计耗尽时间（ETA）双阈值提醒</p>
      </div>
      <button class="m3-btn m3-btn-filled" @click="checkNow" :disabled="checking">
        <span class="ms">account_balance_wallet</span>{{ checking ? '检测中...' : '立即检测余额' }}
      </button>
    </div>

    <div class="m3-card">
      <div v-if="channels.length === 0" class="empty-state">
        {{ loading ? '加载中...' : '暂无支持余额查询的渠道数据，请点击「立即检测余额」' }}
      </div>
      <div v-else class="m3-table-wrap">
        <table class="m3-table">
          <thead>
            <tr>
              <th>渠道</th>
              <th>当前余额</th>
              <th>消耗速率</th>
              <th>预计可用时间</th>
              <th>趋势</th>
              <th>状态</th>
              <th>最近检测</th>
              <th>阈值配置</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="ch in channels" :key="ch.channel_id">
              <td><strong>#{{ ch.channel_id }} {{ ch.name }}</strong></td>
              <td class="mono"><strong>${{ ch.current_balance.toFixed(2) }}</strong></td>
              <td class="mono">${{ ch.burn_rate_per_hour.toFixed(3) }} / h</td>
              <td>
                <span v-if="ch.estimated_hours_left !== null">{{ ch.estimated_hours_left }} 小时</span>
                <span v-else class="muted">样本不足</span>
              </td>
              <td>
                <svg v-if="ch.history?.length >= 2" width="120" height="30">
                  <polyline
                    fill="none"
                    stroke="var(--md-sys-color-primary)"
                    stroke-width="2"
                    :points="sparklinePoints(ch.history)"
                  />
                </svg>
                <span v-else class="muted">-</span>
              </td>
              <td>
                <span
                  class="m3-chip"
                  :class="ch.status === 'critical' || ch.status === 'error' ? 'm3-chip-err' : ch.status === 'warning' || ch.status === 'stale' ? 'm3-chip-warn' : ch.status === 'ok' ? 'm3-chip-ok' : ''"
                  :title="ch.last_poll_error || ''"
                >
                  {{ ch.status }}
                </span>
              </td>
              <td class="muted">{{ fmtTime(ch.last_checked_at) }}</td>
              <td>
                <button class="m3-btn m3-btn-sm m3-btn-outlined" @click="openEdit(ch)">编辑阈值</button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <div v-if="editing" class="m3-card" style="margin-top: 16px">
      <div class="m3-card-title">
        <span>配置渠道 #{{ editing.channel_id }} {{ editing.name }}（填 -1 表示沿用全局默认）</span>
        <button class="m3-btn m3-btn-sm m3-btn-outlined" @click="editing = null">取消</button>
      </div>
      <div class="grid-4" style="margin-bottom: 14px">
        <div class="m3-field">
          <label>警告余额 ($)</label>
          <input v-model.number="editing.min_balance" type="number" step="0.5" class="m3-input" />
        </div>
        <div class="m3-field">
          <label>紧急余额 ($)</label>
          <input v-model.number="editing.critical_balance" type="number" step="0.5" class="m3-input" />
        </div>
        <div class="m3-field">
          <label>警告剩余时间 (小时)</label>
          <input v-model.number="editing.min_hours" type="number" step="1" class="m3-input" />
        </div>
        <div class="m3-field">
          <label>紧急剩余时间 (小时)</label>
          <input v-model.number="editing.critical_hours" type="number" step="1" class="m3-input" />
        </div>
      </div>
      <div style="display: flex; align-items: center; justify-content: space-between">
        <label class="m3-switch">
          <input v-model="editing.enabled" type="checkbox" />
          <span>启用该渠道余额监测</span>
        </label>
        <button class="m3-btn m3-btn-filled" @click="saveConfig">保存渠道配置</button>
      </div>
    </div>
  </div>
</template>
