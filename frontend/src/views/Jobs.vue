<template>
  <div class="page">
    <h1>Jobs</h1>

    <section class="card">
      <div class="hist-bar">
        <span class="meta">{{ activeCount }} running &middot; {{ jobs.length }} total (kept until the server restarts)</span>
        <button class="btn" :disabled="!jobs.length || activeCount === jobs.length" @click="clearFinished">Clear finished</button>
      </div>
      <p class="hint">Every baseline and scan started from the dashboard runs as a job. Progress is live, and a running job can be cancelled; a cancelled job writes nothing.</p>
    </section>

    <section v-if="error" class="card alert">{{ error }}</section>

    <JobProgress v-for="j in jobs" :key="j.id" :job="j" @cancel="cancel" />
    <p v-if="!jobs.length" class="empty">No jobs yet. Start a scan or track a folder and it will show up here.</p>
  </div>
</template>

<script setup>
import { ref, computed, onMounted, onBeforeUnmount } from "vue";
import { api } from "../api/client.js";
import JobProgress from "../components/JobProgress.vue";
import { isActive } from "../composables/jobRunner.js";

const jobs = ref([]);
const error = ref(null);
let timer = null;
let gone = false;

const activeCount = computed(() => jobs.value.filter(isActive).length);

async function load() {
  try {
    jobs.value = (await api.jobs()).data.jobs || [];
    error.value = null;
  } catch (e) {
    error.value = e.message;
  }
  if (!gone) timer = setTimeout(load, activeCount.value ? 500 : 2000);
}

async function cancel(job) {
  try { await api.cancelJob(job.id); } catch (e) { error.value = e.message; }
  load();
}

async function clearFinished() {
  try { await api.clearJobs(); } catch (e) { error.value = e.message; }
  load();
}

onMounted(load);
onBeforeUnmount(() => { gone = true; clearTimeout(timer); });
</script>
