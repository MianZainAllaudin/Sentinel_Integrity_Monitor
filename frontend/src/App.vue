<template>
  <div class="app">
    <nav class="bar">
      <div class="brand">Sentinel</div>
      <button @click="view = 'dashboard'" :class="{ active: view === 'dashboard' }">Dashboard</button>
      <button @click="view = 'folders'" :class="{ active: view === 'folders' }">Tracked Folders</button>
      <button @click="view = 'jobs'" :class="{ active: view === 'jobs' }">Jobs</button>
      <button @click="view = 'alerts'" :class="{ active: view === 'alerts' }">Alerts</button>
      <button @click="view = 'security'" :class="{ active: view === 'security' }">Security</button>
      <button @click="view = 'history'" :class="{ active: view === 'history' }">History</button>
    </nav>

    <div v-if="checking" class="checking">Checking folder size&hellip; this can take a few seconds for big folders.</div>
    <LargeFolderDialog v-if="largeWarning" :warning="largeWarning" @confirm="confirmLarge" @cancel="dismissLarge" />

    <main class="wrap">
      <component :is="views[view]" :key="view" />
    </main>
  </div>
</template>

<script setup>
import { ref } from "vue";
import Dashboard from "./views/Dashboard.vue";
import History from "./views/History.vue";
import Folders from "./views/Folders.vue";
import Jobs from "./views/Jobs.vue";
import Alerts from "./views/Alerts.vue";
import Security from "./views/Security.vue";
import LargeFolderDialog from "./components/LargeFolderDialog.vue";
import { useJobRunner } from "./composables/jobRunner.js";

const { checking, largeWarning, confirmLarge, dismissLarge } = useJobRunner();
const view = ref("dashboard");
const views = { dashboard: Dashboard, folders: Folders, jobs: Jobs, alerts: Alerts, security: Security, history: History };
</script>

<style>
* { box-sizing: border-box; }
body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: #f4f6f8; color: #1f2937; }
.app { display: flex; flex-direction: column; height: 100vh; }
.bar { display: flex; align-items: center; gap: 16px; padding: 14px 24px; background: #111827; color: #fff; }
.brand { font-weight: 700; font-size: 1.125rem; letter-spacing: 0.5px; }
.bar button { background: transparent; border: 1px solid #374151; color: #e5e7eb; padding: 6px 14px; border-radius: 6px; cursor: pointer; font-size: 0.9rem; }
.bar button.active { background: #3b82f6; border-color: #3b82f6; color: #fff; }
.bar button:hover:not(.active) { background: #1f2937; border-color: #6b7280; }
.checking { background: #eff6ff; border-bottom: 1px solid #bfdbfe; color: #1e40af; padding: 8px 24px; font-size: 0.9rem; }
.wrap { flex: 1; overflow: auto; padding: 24px; }
</style>
