<template>
  <div class="job" :class="`job-${job.status}`">
    <div class="job-head">
      <div>
        <strong>{{ title }}</strong>
        <span class="chip" :class="`chip-job-${job.status}`">{{ job.status }}</span>
      </div>
      <button v-if="active" class="btn" @click="$emit('cancel', job)">Cancel</button>
    </div>
    <div class="sub">{{ job.root_path }}</div>

    <div class="bar" :class="{ indeterminate: job.percent === null && active }">
      <div class="bar-fill" :style="{ width: (job.percent === null ? 100 : job.percent) + '%' }"></div>
    </div>

    <div class="job-stats">
      <span>{{ job.phase }}<template v-if="job.percent !== null"> &middot; {{ job.percent }}%</template></span>
      <span v-if="job.files_total">{{ job.files_done.toLocaleString() }} / {{ job.files_total.toLocaleString() }} files</span>
      <span v-if="job.bytes_total">{{ mb(job.bytes_done) }} / {{ mb(job.bytes_total) }}</span>
    </div>
    <div v-if="active && job.current_path" class="sub cur">{{ job.current_path }}</div>

    <div v-if="!active" class="sub">
      {{ job.message }}
      <template v-if="job.result && job.result.scan_status">
        &middot; scan <span class="badge" :class="`badge-${job.result.scan_status}`">{{ job.result.scan_status }}</span>
      </template>
      <template v-if="job.finished_at"> &middot; {{ when(job.finished_at) }}</template>
    </div>
  </div>
</template>

<script setup>
import { computed } from "vue";
import { isActive } from "../composables/jobRunner.js";

const props = defineProps({ job: { type: Object, required: true } });
defineEmits(["cancel"]);

const active = computed(() => isActive(props.job));
const title = computed(() => (props.job.kind === "init" ? "Creating baseline" : "Verifying"));

function mb(n) {
  if (n >= 1073741824) return (n / 1073741824).toFixed(1) + " GB";
  return (n / 1048576).toFixed(n >= 10485760 ? 0 : 1) + " MB";
}
function when(ts) {
  const d = new Date(ts);
  return isNaN(d) ? ts : d.toLocaleTimeString();
}
</script>

<style>
.job { background: #fff; border: 1px solid #e5e7eb; border-radius: 10px; padding: 14px 16px; margin-bottom: 12px; }
.job-head { display: flex; justify-content: space-between; align-items: center; gap: 10px; }
.job .bar { height: 10px; background: #e5e7eb; border-radius: 999px; overflow: hidden; margin: 10px 0 6px; }
.job .bar-fill { height: 100%; background: #3b82f6; border-radius: 999px; transition: width 0.3s ease; }
.job-DONE .bar-fill { background: #16a34a; }
.job-FAILED .bar-fill { background: #dc2626; }
.job-CANCELLED .bar-fill { background: #9ca3af; }
.job .bar.indeterminate .bar-fill { width: 35% !important; animation: slide 1.1s ease-in-out infinite; }
@keyframes slide { 0% { margin-left: -35%; } 100% { margin-left: 100%; } }
.job-stats { display: flex; gap: 16px; flex-wrap: wrap; font-size: 0.85rem; color: #374151; }
.job .cur { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.chip-job-QUEUED, .chip-job-CANCELLED { background: #6b7280; }
.chip-job-COUNTING, .chip-job-RUNNING { background: #2563eb; }
.chip-job-DONE { background: #16a34a; }
.chip-job-FAILED { background: #dc2626; }
.job .chip { margin-left: 8px; }
</style>
