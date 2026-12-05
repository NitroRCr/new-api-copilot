<script setup lang="ts">
import { onMounted, ref, watch } from 'vue'
import { api, fmtQuota, fmtTime, notify } from '../api'

const statusFilter = ref('review')
const items = ref<any[]>([])
const loading = ref(false)
const scanning = ref(false)
const selected = ref<any>(null)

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
    await load()
  } catch (e: any) {
    notify('扫描失败: ' + e.message)
  } finally {
    scanning.value = false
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

watch(statusFilter, load)
onMounted(load)
</script>

<template>
  <div>
    <div class="page-header">
      <div>
        <h1 class="page-title">智能风控</h1>
        <p class="page-sub">基于多维特征、图关联与 LLM 研判识别羊毛小号；内置已充值硬性白名单与一键回滚</p>
      </div>
      <div style="display: flex; gap: 8px">
        <button class="m3-btn m3-btn-filled" @click="triggerScan" :disabled="scanning">
          <span class="ms">radar</span>{{ scanning ? '扫描中...' : '立即扫描新用户' }}
        </button>
      </div>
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
            <tr v-for="c in items" :key="c.user_id" @click="selected = c" style="cursor: pointer">
              <td>
                <strong>#{{ c.user_id }} {{ c.username }}</strong>
                <div class="muted" style="font-size: 12px">请求 {{ c.request_count }} 次 · Phase {{ c.phase }}</div>
              </td>
              <td>
                <div>{{ c.email || '-' }}</div>
                <div v-if="c.github_id" class="muted mono">GH: {{ c.github_id }}</div>
              </td>
              <td>
                <strong>{{ c.rule_score }}</strong> / <strong>{{ c.risk_score }}</strong>
                <div class="muted" style="font-size: 11px">置信度 {{ (c.confidence * 100).toFixed(0) }}%</div>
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
                    v-if="c.status === 'acted' && !c.reverted"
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
          </tbody>
        </table>
      </div>
    </div>

    <!-- Detail Card -->
    <div v-if="selected" class="m3-card" style="margin-top: 16px">
      <div class="m3-card-title">
        <span>详情：#{{ selected.user_id }} {{ selected.username }}</span>
        <div style="display: flex; gap: 8px">
          <button
            v-if="selected.status !== 'acted' && !selected.whitelisted"
            class="m3-btn m3-btn-sm m3-btn-tonal"
            @click="reevaluate(selected.user_id)"
          >
            重新评估
          </button>
          <button class="m3-btn m3-btn-sm m3-btn-outlined" @click="selected = null">关闭</button>
        </div>
      </div>

      <div class="grid-2">
        <div>
          <h4 style="margin: 0 0 8px">研判理由</h4>
          <ul style="margin: 0; padding-left: 18px">
            <li v-for="(r, i) in selected.reasons || []" :key="i">{{ r }}</li>
          </ul>

          <h4 style="margin: 16px 0 8px">关联图谱</h4>
          <div class="mono" style="font-size: 12px; line-height: 1.8">
            <div>同归一化邮箱用户：{{ JSON.stringify(selected.relations?.shared_norm_email_users || []) }}</div>
            <div>同 IP 用户：{{ JSON.stringify(selected.relations?.shared_ip_users || []) }}（滥用：{{ JSON.stringify(selected.relations?.shared_ip_abuse || []) }}）</div>
            <div>同网段用户：{{ JSON.stringify(selected.relations?.shared_subnet_users || []) }}（滥用：{{ JSON.stringify(selected.relations?.shared_subnet_abuse || []) }}）</div>
            <div>同 UA 滥用用户：{{ JSON.stringify(selected.relations?.shared_ua_abuse || []) }}</div>
          </div>
        </div>

        <div>
          <h4 style="margin: 0 0 8px">提取特征</h4>
          <pre class="feature-pre">{{ JSON.stringify(selected.features, null, 2) }}</pre>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.feature-pre {
  margin: 0;
  padding: 12px;
  border-radius: var(--md-shape-md);
  background: var(--md-sys-color-surface-container-low);
  font-size: 12px;
  max-height: 280px;
  overflow: auto;
}
</style>
