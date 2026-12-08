<script setup lang="ts">
import { onMounted, ref, watch } from 'vue'
import { api, fmtQuota, fmtTime, notify } from '../api'

const statusFilter = ref('review')
const items = ref<any[]>([])
const loading = ref(false)
const scanning = ref(false)
const syncingDisabled = ref(false)
const resettingBaseline = ref(false)
const selected = ref<any>(null)
const baseline = ref<{ only_new_users: boolean; baseline_user_id: number; initialized: boolean } | null>(null)

async function loadBaseline() {
  try {
    baseline.value = await api('/api/risk/baseline')
  } catch {
    // ignore
  }
}

async function load() {
  loading.value = true
  try {
    const res = await api(`/api/risk/cases?status=${statusFilter.value}`)
    items.value = res.items || []
    if (selected.value) {
      selected.value = items.value.find((x) => x.user_id === selected.value.user_id) || null
    }
  } catch (e: any) {
    notify('加载风控列表失败: ' + e.message)
  } finally {
    loading.value = false
  }
}

async function triggerScan() {
  scanning.value = true
  try {
    const res = await api('/api/risk/scan', { method: 'POST' })
    notify(`扫描完成，本次评估 ${res.evaluated} 个账号`)
    await Promise.all([load(), loadBaseline()])
  } catch (e: any) {
    notify('扫描失败: ' + e.message)
  } finally {
    scanning.value = false
  }
}

async function syncDisabled() {
  syncingDisabled.value = true
  try {
    let startPage = 1
    let totalSynced = 0
    let totalScanned = 0
    let totalFailed = 0
    let truncated = false
    for (let round = 0; round < 15; round++) {
      const res = await api('/api/risk/sync-disabled', {
        method: 'POST',
        body: JSON.stringify({ start_page: startPage }),
      })
      totalSynced += res.synced || 0
      totalScanned += res.scanned || 0
      totalFailed += res.failed || 0
      truncated = !!res.truncated
      if (!truncated || !res.next_page) {
        break
      }
      startPage = res.next_page
    }
    const parts = [`扫描 ${totalScanned} 个用户`, `新增归档 ${totalSynced} 个已禁用账号`]
    if (totalFailed > 0) parts.push(`失败 ${totalFailed} 个（下次可重试）`)
    if (truncated) parts.push(`用户总数较大，已达单次分页上限`)
    notify('同步完成：' + parts.join('，'))
    await load()
  } catch (e: any) {
    notify('同步已禁用用户失败: ' + e.message)
  } finally {
    syncingDisabled.value = false
  }
}

async function resetBaselineLatest() {
  resettingBaseline.value = true
  try {
    baseline.value = await api('/api/risk/baseline', {
      method: 'POST',
      body: JSON.stringify({ mode: 'latest' }),
    })
    notify(`水位线已更新为当前最新用户 ID #${baseline.value?.baseline_user_id}`)
  } catch (e: any) {
    notify('更新水位线失败: ' + e.message)
  } finally {
    resettingBaseline.value = false
  }
}

async function doAction(userId: number, action: string) {
  try {
    await api(`/api/risk/cases/${userId}/action`, {
      method: 'POST',
      body: JSON.stringify({ action }),
    })
    notify('操作成功')
    await load()
  } catch (e: any) {
    notify('操作失败: ' + e.message)
  }
}

async function reevaluate(userId: number) {
  try {
    await api(`/api/risk/cases/${userId}/reevaluate`, { method: 'POST' })
    notify('已重新评估')
    await load()
  } catch (e: any) {
    notify('重评失败: ' + e.message)
  }
}

function toggleSelect(c: any) {
  selected.value = selected.value?.user_id === c.user_id ? null : c
}

watch(statusFilter, load)
onMounted(() => {
  load()
  loadBaseline()
})
</script>

<template>
  <div>
    <div class="page-header">
      <div>
        <h1 class="page-title">智能风控</h1>
        <p class="page-sub">基于多维特征、图关联与 LLM 研判识别羊毛小号；内置已充值硬性白名单与一键回滚</p>
      </div>
      <div style="display: flex; gap: 8px; flex-wrap: wrap">
        <button class="m3-btn m3-btn-tonal" @click="syncDisabled" :disabled="syncingDisabled">
          <span class="ms">person_off</span>{{ syncingDisabled ? '同步中...' : '同步已禁用用户' }}
        </button>
        <button class="m3-btn m3-btn-filled" @click="triggerScan" :disabled="scanning">
          <span class="ms">radar</span>{{ scanning ? '扫描中...' : '立即扫描新用户' }}
        </button>
      </div>
    </div>

    <div v-if="baseline?.only_new_users" class="m3-card" style="margin-bottom: 14px; padding: 12px 16px; display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap">
      <div style="font-size: 13px">
        <strong>新用户水位线：</strong>
        <span v-if="baseline.initialized">仅判定 <code class="mono">ID &gt; {{ baseline.baseline_user_id }}</code> 的新注册用户（存量用户不判定）</span>
        <span v-else class="muted">尚未初始化，首次扫描将自动记录当前最新用户 ID 并跳过存量用户</span>
      </div>
      <button class="m3-btn m3-btn-sm m3-btn-outlined" @click="resetBaselineLatest" :disabled="resettingBaseline">
        {{ resettingBaseline ? '更新中...' : '重置为当前最新 ID' }}
      </button>
    </div>

    <div style="display: flex; gap: 8px; margin-bottom: 16px; flex-wrap: wrap">
      <button
        v-for="tab in [
          { key: 'review', label: '待复核' },
          { key: 'acted', label: '已处置' },
          { key: 'clean', label: '正常放行' },
          { key: 'dismissed', label: '已忽略 / 白名单' },
          { key: 'all', label: '全部' },
        ]"
        :key="tab.key"
        class="m3-btn m3-btn-sm"
        :class="statusFilter === tab.key ? 'm3-btn-filled' : 'm3-btn-tonal'"
        @click="statusFilter = tab.key"
      >
        {{ tab.label }}
      </button>
    </div>

    <div class="m3-card">
      <div v-if="items.length === 0" class="empty-state">
        {{ loading ? '加载中...' : '当前分类下暂无记录' }}
      </div>
      <div v-else class="m3-table-wrap">
        <table class="m3-table">
          <thead>
            <tr>
              <th>用户</th>
              <th>邮箱 / GitHub</th>
              <th>规则分 / LLM分</th>
              <th>判定</th>
              <th>处置状态</th>
              <th>额度快照</th>
              <th>更新时间</th>
              <th>操作</th>
            </tr>
          </thead>
          <tbody>
            <template v-for="c in items" :key="c.user_id">
              <tr
                class="case-row"
                :class="{ 'is-expanded': selected?.user_id === c.user_id }"
                @click="toggleSelect(c)"
              >
                <td>
                  <div style="display: flex; align-items: flex-start; gap: 6px">
                    <span class="ms expand-icon" :class="{ open: selected?.user_id === c.user_id }">
                      chevron_right
                    </span>
                    <div>
                      <strong>#{{ c.user_id }} {{ c.username }}</strong>
                      <div class="muted" style="font-size: 12px">请求 {{ c.request_count }} 次 · Phase {{ c.phase }}</div>
                    </div>
                  </div>
                </td>
                <td>
                  <div>{{ c.email || '-' }}</div>
                  <div v-if="c.github_id" class="muted mono">GH: {{ c.github_id }}</div>
                </td>
                <td>
                  <template v-if="c.action_taken === 'upstream_disabled'">
                    <span class="muted">- / -</span>
                    <div class="muted" style="font-size: 11px">上游已禁用</div>
                  </template>
                  <template v-else-if="c.llm_status === 'failed'">
                    <strong>{{ c.rule_score }}</strong> /
                    <span class="m3-chip m3-chip-err" :title="c.llm_error || 'LLM 判定失败'" style="font-size: 11px; padding: 2px 6px">
                      LLM 失败
                    </span>
                  </template>
                  <template v-else-if="c.llm_status === 'ok'">
                    <strong>{{ c.rule_score }}</strong> / <strong>{{ c.risk_score }}</strong>
                    <div class="muted" style="font-size: 11px">置信度 {{ (c.confidence * 100).toFixed(0) }}%</div>
                  </template>
                  <template v-else-if="c.llm_status === 'unknown'">
                    <strong>{{ c.rule_score }}</strong> / <span class="muted">?</span>
                    <div class="muted" style="font-size: 11px">历史记录（未知状态）</div>
                  </template>
                  <template v-else>
                    <strong>{{ c.rule_score }}</strong> / <span class="muted">-</span>
                    <div class="muted" style="font-size: 11px">未调用 LLM</div>
                  </template>
                </td>
                <td>
                  <span
                    class="m3-chip"
                    :class="c.verdict === 'abuse' ? 'm3-chip-err' : c.verdict === 'suspicious' ? 'm3-chip-warn' : 'm3-chip-ok'"
                  >
                    {{ c.verdict }}
                  </span>
                </td>
                <td>
                  <span class="mono">{{ c.action_taken }}</span>
                </td>
                <td>
                  <div>原 {{ fmtQuota(c.quota_before) }}</div>
                  <div class="muted" style="font-size: 12px">已用 {{ fmtQuota(c.used_quota) }}</div>
                </td>
                <td class="muted">{{ fmtTime(c.updated_at) }}</td>
                <td @click.stop>
                  <div style="display: flex; gap: 6px; flex-wrap: wrap">
                    <button
                      v-if="c.status !== 'acted' && !c.whitelisted"
                      class="m3-btn m3-btn-sm m3-btn-danger"
                      @click="doAction(c.user_id, 'zero_quota')"
                    >
                      清零
                    </button>
                    <button
                      v-if="c.status === 'acted' && !c.reverted && c.action_taken !== 'upstream_disabled'"
                      class="m3-btn m3-btn-sm m3-btn-tonal"
                      @click="doAction(c.user_id, 'revert')"
                    >
                      回滚+加白
                    </button>
                    <button
                      v-if="!c.whitelisted && c.status !== 'acted'"
                      class="m3-btn m3-btn-sm m3-btn-outlined"
                      @click="doAction(c.user_id, 'whitelist')"
                    >
                      加白
                    </button>
                  </div>
                </td>
              </tr>

              <tr v-if="selected?.user_id === c.user_id" class="detail-row">
                <td colspan="8" class="detail-cell">
                  <div class="detail-panel">
                    <div class="m3-card-title">
                      <span>详情：#{{ c.user_id }} {{ c.username }}</span>
                      <div style="display: flex; gap: 8px">
                        <button
                          v-if="c.status !== 'acted' && !c.whitelisted"
                          class="m3-btn m3-btn-sm m3-btn-tonal"
                          @click="reevaluate(c.user_id)"
                        >
                          重新评估
                        </button>
                        <button class="m3-btn m3-btn-sm m3-btn-outlined" @click="selected = null">收起</button>
                      </div>
                    </div>

                    <div v-if="c.llm_status === 'failed'" class="llm-error-banner">
                      <strong>LLM 判定失败：</strong>
                      <span class="mono">{{ c.llm_error || '未知错误' }}</span>
                      <pre v-if="c.llm_raw" class="feature-pre" style="margin-top: 8px; max-height: 120px">{{ c.llm_raw }}</pre>
                    </div>

                    <div class="grid-2">
                      <div>
                        <h4 style="margin: 0 0 8px">研判理由</h4>
                        <ul v-if="c.reasons && c.reasons.length" style="margin: 0; padding-left: 18px">
                          <li v-for="(r, i) in c.reasons" :key="i">{{ r }}</li>
                        </ul>
                        <div v-else class="muted">暂无研判理由</div>

                        <h4 style="margin: 16px 0 8px">关联图谱</h4>
                        <div class="mono" style="font-size: 12px; line-height: 1.8">
                          <div>同归一化邮箱用户：{{ JSON.stringify(c.relations?.shared_norm_email_users || []) }}（滥用：{{ JSON.stringify(c.relations?.shared_norm_email_abuse || []) }}）</div>
                          <div>同邮箱后缀滥用用户：{{ JSON.stringify(c.relations?.shared_email_domain_abuse || []) }}</div>
                          <div>同 IP 用户：{{ JSON.stringify(c.relations?.shared_ip_users || []) }}（滥用：{{ JSON.stringify(c.relations?.shared_ip_abuse || []) }}）</div>
                          <div>同网段用户：{{ JSON.stringify(c.relations?.shared_subnet_users || []) }}（滥用：{{ JSON.stringify(c.relations?.shared_subnet_abuse || []) }}）</div>
                          <div>同 UA 滥用用户：{{ JSON.stringify(c.relations?.shared_ua_abuse || []) }}</div>
                        </div>
                      </div>

                      <div>
                        <h4 style="margin: 0 0 8px">提取特征</h4>
                        <pre class="feature-pre">{{ JSON.stringify(c.features, null, 2) }}</pre>
                      </div>
                    </div>
                  </div>
                </td>
              </tr>
            </template>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</template>

<style scoped>
.case-row {
  cursor: pointer;
}
.case-row.is-expanded td {
  background: var(--md-sys-color-surface-container-low);
  border-bottom-color: transparent;
}
.expand-icon {
  font-size: 18px;
  color: var(--md-sys-color-on-surface-variant);
  transition: transform 0.15s ease;
  margin-top: 1px;
  flex-shrink: 0;
}
.expand-icon.open {
  transform: rotate(90deg);
  color: var(--md-sys-color-primary);
}
.detail-row:hover td,
.detail-cell {
  background: var(--md-sys-color-surface-container-low) !important;
  padding: 0 12px 14px 12px;
}
.detail-panel {
  background: var(--md-sys-color-surface-container-lowest);
  border: 1px solid var(--md-sys-color-outline-variant);
  border-left: 3px solid var(--md-sys-color-primary);
  border-radius: var(--md-shape-md);
  padding: 16px;
}
.feature-pre {
  margin: 0;
  padding: 12px;
  border-radius: var(--md-shape-md);
  background: var(--md-sys-color-surface-container-low);
  font-size: 12px;
  max-height: 280px;
  overflow: auto;
}
.llm-error-banner {
  margin-bottom: 14px;
  padding: 10px 14px;
  border-radius: var(--md-shape-md);
  background: var(--md-sys-color-error-container);
  color: var(--md-sys-color-on-error-container);
  font-size: 13px;
  word-break: break-word;
}
</style>
