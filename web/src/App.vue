<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api, snackbarMsg } from './api'
import LoginView from './views/LoginView.vue'

const route = useRoute()
const router = useRouter()

const authState = ref<'checking' | 'authed' | 'guest'>('checking')
const currentUser = ref('')

const navItems = [
  { path: '/', label: '总览', icon: 'dashboard' },
  { path: '/risk', label: '智能风控', icon: 'shield_person' },
  { path: '/monitor', label: '异常监控', icon: 'monitoring' },
  { path: '/balance', label: '上游余额', icon: 'account_balance_wallet' },
  { path: '/settings', label: '系统设置', icon: 'tune' },
]

async function checkAuth() {
  try {
    const res = await api<{ username: string }>('/api/auth/me')
    currentUser.value = res.username
    authState.value = 'authed'
  } catch {
    authState.value = 'guest'
  }
}

async function logout() {
  await api('/api/auth/logout', { method: 'POST' })
  currentUser.value = ''
  authState.value = 'guest'
}

function onLoggedIn(username: string) {
  currentUser.value = username
  authState.value = 'authed'
}

onMounted(checkAuth)
</script>

<template>
  <div v-if="authState === 'checking'" class="empty-state" style="padding-top: 120px">加载中...</div>

  <LoginView v-else-if="authState === 'guest'" @logged-in="onLoggedIn" />

  <div v-else class="app-shell">
    <aside class="nav-rail">
      <div class="rail-brand" @click="router.push('/')">
        <span class="ms rail-logo">shield_person</span>
        <span class="rail-title">Copilot</span>
      </div>

      <nav class="rail-nav">
        <button
          v-for="item in navItems"
          :key="item.path"
          class="rail-item"
          :class="{ active: route.path === item.path }"
          @click="router.push(item.path)"
        >
          <span class="rail-pill">
            <span class="ms">{{ item.icon }}</span>
          </span>
          <span class="rail-label">{{ item.label }}</span>
        </button>
      </nav>

      <div class="rail-footer">
        <button class="rail-item" @click="logout" :title="'退出登录 (' + currentUser + ')'">
          <span class="rail-pill"><span class="ms">logout</span></span>
          <span class="rail-label">退出</span>
        </button>
      </div>
    </aside>

    <main class="main-content">
      <div class="content-inner">
        <router-view />
      </div>
    </main>
  </div>

  <div v-if="snackbarMsg" class="snackbar">{{ snackbarMsg }}</div>
</template>

<style scoped>
.app-shell {
  display: flex;
  min-height: 100vh;
}

.nav-rail {
  width: 88px;
  flex-shrink: 0;
  background: var(--md-sys-color-surface-container-low);
  border-right: 1px solid var(--md-sys-color-outline-variant);
  display: flex;
  flex-direction: column;
  align-items: center;
  padding: 16px 8px;
  position: sticky;
  top: 0;
  height: 100vh;
}

.rail-brand {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 4px;
  margin-bottom: 24px;
  cursor: pointer;
}

.rail-logo {
  width: 44px;
  height: 44px;
  border-radius: 14px;
  background: var(--md-sys-color-primary);
  color: var(--md-sys-color-on-primary);
  font-size: 24px;
}

.rail-title {
  font-size: 11px;
  font-weight: 700;
  color: var(--md-sys-color-primary);
  letter-spacing: 0.04em;
}

.rail-nav {
  display: flex;
  flex-direction: column;
  gap: 10px;
  width: 100%;
  flex: 1;
}

.rail-item {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 4px;
  border: none;
  background: transparent;
  cursor: pointer;
  padding: 4px 0;
  color: var(--md-sys-color-on-surface-variant);
  font-family: inherit;
}

.rail-pill {
  width: 56px;
  height: 32px;
  border-radius: var(--md-shape-full);
  display: flex;
  align-items: center;
  justify-content: center;
  transition: background-color 0.15s ease;
}

.rail-item:hover .rail-pill {
  background: var(--md-sys-color-surface-container-high);
}

.rail-item.active {
  color: var(--md-sys-color-on-secondary-container);
  font-weight: 600;
}

.rail-item.active .rail-pill {
  background: var(--md-sys-color-secondary-container);
}

.rail-label {
  font-size: 12px;
}

.rail-footer {
  margin-top: auto;
}

.main-content {
  flex: 1;
  min-width: 0;
  padding: 24px 28px;
}

.content-inner {
  max-width: 1280px;
  margin: 0 auto;
}

@media (max-width: 720px) {
  .app-shell {
    flex-direction: column;
  }
  .nav-rail {
    width: 100%;
    height: auto;
    position: sticky;
    top: 0;
    flex-direction: row;
    justify-content: space-between;
    padding: 8px 12px;
    border-right: none;
    border-bottom: 1px solid var(--md-sys-color-outline-variant);
    z-index: 20;
  }
  .rail-brand,
  .rail-footer {
    display: none;
  }
  .rail-nav {
    flex-direction: row;
    justify-content: space-around;
  }
  .main-content {
    padding: 16px;
  }
}
</style>
