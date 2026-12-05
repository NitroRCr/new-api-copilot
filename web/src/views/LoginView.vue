<script setup lang="ts">
import { ref } from 'vue'
import { api } from '../api'

const emit = defineEmits<{ (e: 'logged-in', username: string): void }>()

const username = ref('admin')
const password = ref('')
const loading = ref(false)
const errMsg = ref('')

async function submit() {
  errMsg.value = ''
  loading.value = true
  try {
    const res = await api<{ username: string }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username: username.value, password: password.value }),
    })
    emit('logged-in', res.username)
  } catch (e: any) {
    errMsg.value = e.message || '登录失败'
  } finally {
    loading.value = false
  }
}
</script>

<template>
  <div class="login-wrap">
    <form class="m3-card login-card" @submit.prevent="submit">
      <div class="login-brand">
        <span class="ms brand-icon">shield_person</span>
        <div>
          <h1 style="margin: 0; font-size: 20px">New-API Copilot</h1>
          <p class="muted" style="margin: 2px 0 0; font-size: 13px">AI 网关智能管理与风控中心</p>
        </div>
      </div>

      <div class="m3-field">
        <label>管理员账号</label>
        <input v-model="username" class="m3-input" autocomplete="username" required />
      </div>

      <div class="m3-field">
        <label>密码</label>
        <input v-model="password" type="password" class="m3-input" autocomplete="current-password" required />
      </div>

      <div v-if="errMsg" class="m3-chip m3-chip-err">{{ errMsg }}</div>

      <button type="submit" class="m3-btn m3-btn-filled" :disabled="loading" style="width: 100%">
        {{ loading ? '登录中...' : '登录' }}
      </button>
    </form>
  </div>
</template>

<style scoped>
.login-wrap {
  min-height: 100vh;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 20px;
  background: var(--md-sys-color-surface-container-low);
}
.login-card {
  width: 100%;
  max-width: 380px;
  display: flex;
  flex-direction: column;
  gap: 16px;
  padding: 28px;
}
.login-brand {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 4px;
}
.brand-icon {
  width: 44px;
  height: 44px;
  border-radius: 14px;
  background: var(--md-sys-color-primary-container);
  color: var(--md-sys-color-on-primary-container);
  font-size: 26px;
}
</style>
