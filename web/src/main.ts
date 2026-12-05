import { createApp } from 'vue'
import { createRouter, createWebHistory } from 'vue-router'
import './styles/m3.css'
import App from './App.vue'
import OverviewView from './views/OverviewView.vue'
import RiskView from './views/RiskView.vue'
import MonitorView from './views/MonitorView.vue'
import BalanceView from './views/BalanceView.vue'
import SettingsView from './views/SettingsView.vue'

const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/', component: OverviewView },
    { path: '/risk', component: RiskView },
    { path: '/monitor', component: MonitorView },
    { path: '/balance', component: BalanceView },
    { path: '/settings', component: SettingsView },
  ],
})

createApp(App).use(router).mount('#app')
