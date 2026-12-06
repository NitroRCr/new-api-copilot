<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { api, notify } from '../api'

const form = ref<any>(null)
const saving = ref(false)
const testingAPI = ref(false)
const testingSMTP = ref(false)

async function load() {
  try {
    form.value = await api('/api/settings')
  } catch (e: any) {
    notify('加载设置失败: ' + e.message)
  }
}

async function save() {
  saving.value = true
  try {
    form.value = await api('/api/settings', {
      method: 'PUT',
      body: JSON.stringify(form.value),
    })
    notify('设置已保存并立即生效')
  } catch (e: any) {
    notify('保存失败: ' + e.message)
  } finally {
    saving.value = false
  }
}

async function testNewAPI() {
  testingAPI.value = true
  try {
    const res = await api('/api/settings/test-newapi', {
      method: 'POST',
      body: JSON.stringify(form.value.new_api),
    })
    const opsNote = res.ops_read ? '（含 ops:read 监控权限）' : '（无 ops:read，仅基础权限）'
    notify(`连接成功！用户总数：${res.total_users}${opsNote}`)
  } catch (e: any) {
    notify('测试失败: ' + e.message)
  } finally {
    testingAPI.value = false
  }
}

async function testSMTP() {
  testingSMTP.value = true
  try {
    await api('/api/settings/test-smtp', {
      method: 'POST',
      body: JSON.stringify(form.value.smtp),
    })
    notify('测试邮件已发送，请查收')
  } catch (e: any) {
    notify('发送失败: ' + e.message)
  } finally {
    testingSMTP.value = false
  }
}

onMounted(load)
</script>

<template>
  <div v-if="form">
    <div class="page-header">
      <div>
        <h1 class="page-title">系统设置</h1>
        <p class="page-sub">配置 new-api 连接、独立风控 LLM、SMTP 邮件以及各模块阈值</p>
      </div>
      <button class="m3-btn m3-btn-filled" @click="save" :disabled="saving">
        <span class="ms">save</span>{{ saving ? '保存中...' : '保存全部设置' }}
      </button>
    </div>

    <div style="display: flex; flex-direction: column; gap: 16px">
      <!-- new-api -->
      <section class="m3-card">
        <h2 class="m3-card-title">
          <span>new-api 连接</span>
          <button class="m3-btn m3-btn-sm m3-btn-tonal" @click="testNewAPI" :disabled="testingAPI">
            {{ testingAPI ? '测试中...' : '测试连接' }}
          </button>
        </h2>
        <div class="grid-4">
          <div class="m3-field">
            <label>Base URL</label>
            <input v-model="form.new_api.base_url" class="m3-input" placeholder="http://new-api:3000" />
          </div>
          <div class="m3-field">
            <label>Admin Access Token</label>
            <input v-model="form.new_api.admin_token" type="password" class="m3-input" placeholder="Bearer Token" />
          </div>
          <div class="m3-field">
            <label>Admin User ID（旧版兼容，可选）</label>
            <input v-model.number="form.new_api.admin_user_id" type="number" class="m3-input" />
          </div>
        </div>
      </section>

      <!-- LLM -->
      <section class="m3-card">
        <h2 class="m3-card-title"><span>风控 LLM（建议使用独立 OpenAI 兼容接口）</span></h2>
        <div class="grid-4">
          <div class="m3-field">
            <label>API Base URL</label>
            <input v-model="form.llm.base_url" class="m3-input" placeholder="https://api.openai.com/v1" />
          </div>
          <div class="m3-field">
            <label>API Key</label>
            <input v-model="form.llm.api_key" type="password" class="m3-input" />
          </div>
          <div class="m3-field">
            <label>模型名称</label>
            <input v-model="form.llm.model" class="m3-input" placeholder="gpt-4o-mini" />
          </div>
          <div class="m3-field">
            <label>超时时间 (秒)</label>
            <input v-model.number="form.llm.timeout_sec" type="number" class="m3-input" />
          </div>
        </div>
      </section>

      <!-- SMTP -->
      <section class="m3-card">
        <h2 class="m3-card-title">
          <span>SMTP 邮件通知</span>
          <button class="m3-btn m3-btn-sm m3-btn-tonal" @click="testSMTP" :disabled="testingSMTP">
            {{ testingSMTP ? '发送中...' : '发送测试邮件' }}
          </button>
        </h2>
        <div style="margin-bottom: 12px">
          <label class="m3-switch">
            <input v-model="form.smtp.enabled" type="checkbox" />
            <span>启用 SMTP 告警通知</span>
          </label>
        </div>
        <div class="grid-4">
          <div class="m3-field">
            <label>SMTP Host</label>
            <input v-model="form.smtp.host" class="m3-input" placeholder="smtp.qq.com" />
          </div>
          <div class="m3-field">
            <label>端口 (465 SSL / 587 STARTTLS)</label>
            <input v-model.number="form.smtp.port" type="number" class="m3-input" />
          </div>
          <div class="m3-field">
            <label>用户名</label>
            <input v-model="form.smtp.username" class="m3-input" />
          </div>
          <div class="m3-field">
            <label>密码 / 授权码</label>
            <input v-model="form.smtp.password" type="password" class="m3-input" />
          </div>
          <div class="m3-field">
            <label>发件人 (From)</label>
            <input v-model="form.smtp.from" class="m3-input" />
          </div>
          <div class="m3-field">
            <label>收件人 (To，多个逗号分隔)</label>
            <input v-model="form.smtp.to" class="m3-input" />
          </div>
          <div class="m3-field">
            <label>同类告警冷却时间 (分钟)</label>
            <input v-model.number="form.smtp.cooldown_minutes" type="number" class="m3-input" />
          </div>
          <div class="m3-field" style="justify-content: flex-end">
            <label class="m3-switch">
              <input v-model="form.smtp.use_tls" type="checkbox" />
              <span>使用 TLS / STARTTLS</span>
            </label>
          </div>
        </div>
      </section>

      <!-- Risk -->
      <section class="m3-card">
        <h2 class="m3-card-title"><span>智能风控策略</span></h2>
        <div style="display: flex; gap: 20px; flex-wrap: wrap; margin-bottom: 14px">
          <label class="m3-switch"><input v-model="form.risk.enabled" type="checkbox" /><span>启用定时风控扫描</span></label>
          <label class="m3-switch"><input v-model="form.risk.dry_run" type="checkbox" /><span>观察模式 (Dry-Run，不自动扣零)</span></label>
          <label class="m3-switch"><input v-model="form.risk.only_new_users" type="checkbox" /><span>仅判定接入后的新用户（跳过存量）</span></label>
          <label class="m3-switch"><input v-model="form.risk.update_remark" type="checkbox" /><span>清零时写入用户备注</span></label>
          <label class="m3-switch"><input v-model="form.risk.use_github_api" type="checkbox" /><span>调用 GitHub API 查注册时间</span></label>
        </div>
        <div class="grid-4">
          <div class="m3-field">
            <label>扫描间隔 (秒)</label>
            <input v-model.number="form.risk.scan_interval_sec" type="number" class="m3-input" />
          </div>
          <div class="m3-field">
            <label>送审 LLM 规则分阈值</label>
            <input v-model.number="form.risk.rule_threshold" type="number" class="m3-input" />
          </div>
          <div class="m3-field">
            <label>自动清零最低规则分</label>
            <input v-model.number="form.risk.auto_action_min_rule_score" type="number" class="m3-input" />
          </div>
          <div class="m3-field">
            <label>自动清零风险分阈值</label>
            <input v-model.number="form.risk.auto_action_threshold" type="number" class="m3-input" />
          </div>
          <div class="m3-field">
            <label>自动清零最低置信度 (0-1)</label>
            <input v-model.number="form.risk.auto_action_min_confidence" type="number" step="0.05" class="m3-input" />
          </div>
          <div class="m3-field">
            <label>初始赠送额度 (500000=$1)</label>
            <input v-model.number="form.risk.initial_gift_quota" type="number" class="m3-input" />
          </div>
          <div class="m3-field">
            <label>仅扫描 N 天内新号</label>
            <input v-model.number="form.risk.max_user_age_days" type="number" class="m3-input" />
          </div>
          <div class="m3-field">
            <label>10 分钟熔断上限</label>
            <input v-model.number="form.risk.circuit_breaker_max_10m" type="number" class="m3-input" />
          </div>
          <div class="m3-field">
            <label>GitHub Token (可选，提频用)</label>
            <input v-model="form.risk.github_api_token" type="password" class="m3-input" />
          </div>
        </div>
      </section>

      <!-- Monitor & Balance -->
      <section class="m3-card">
        <h2 class="m3-card-title"><span>异常监控与上游余额默认阈值</span></h2>
        <div style="display: flex; gap: 20px; flex-wrap: wrap; margin-bottom: 14px">
          <label class="m3-switch"><input v-model="form.monitor.enabled" type="checkbox" /><span>启用异常监测</span></label>
          <label class="m3-switch"><input v-model="form.monitor.host_monitor_enabled" type="checkbox" /><span>启用宿主机硬件采集（同机部署可选）</span></label>
          <label class="m3-switch"><input v-model="form.monitor.llm_summary_enabled" type="checkbox" /><span>告警邮件附带 LLM 根因摘要</span></label>
          <label class="m3-switch"><input v-model="form.balance.enabled" type="checkbox" /><span>启用上游余额监控</span></label>
        </div>
        <div class="grid-4">
          <div class="m3-field">
            <label>监控间隔 / 窗口 (秒)</label>
            <div style="display: flex; gap: 6px">
              <input v-model.number="form.monitor.interval_sec" type="number" class="m3-input" style="width: 50%" />
              <input v-model.number="form.monitor.window_sec" type="number" class="m3-input" style="width: 50%" />
            </div>
          </div>
          <div class="m3-field">
            <label>全局失败率阈值 (0-1)</label>
            <input v-model.number="form.monitor.error_rate_threshold" type="number" step="0.05" class="m3-input" />
          </div>
          <div class="m3-field">
            <label>CPU / 内存 / 磁盘阈值 (%)</label>
            <div style="display: flex; gap: 4px">
              <input v-model.number="form.monitor.cpu_threshold" type="number" class="m3-input" style="width: 33%" />
              <input v-model.number="form.monitor.memory_threshold" type="number" class="m3-input" style="width: 33%" />
              <input v-model.number="form.monitor.disk_threshold" type="number" class="m3-input" style="width: 33%" />
            </div>
          </div>
          <div class="m3-field">
            <label>余额检测间隔 (分钟)</label>
            <input v-model.number="form.balance.interval_min" type="number" class="m3-input" />
          </div>
          <div class="m3-field">
            <label>默认警告 / 紧急余额 ($)</label>
            <div style="display: flex; gap: 6px">
              <input v-model.number="form.balance.default_min_balance" type="number" step="0.5" class="m3-input" style="width: 50%" />
              <input v-model.number="form.balance.default_critical_balance" type="number" step="0.5" class="m3-input" style="width: 50%" />
            </div>
          </div>
          <div class="m3-field">
            <label>默认警告 / 紧急剩余时间 (小时)</label>
            <div style="display: flex; gap: 6px">
              <input v-model.number="form.balance.default_min_hours" type="number" class="m3-input" style="width: 50%" />
              <input v-model.number="form.balance.default_critical_hours" type="number" class="m3-input" style="width: 50%" />
            </div>
          </div>
        </div>
      </section>
    </div>
  </div>
</template>
