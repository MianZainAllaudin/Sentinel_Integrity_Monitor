<template>
  <div class="page">
    <h1>Alerts</h1>

    <section class="card">
      <p class="hint" style="margin-top:0">
        When a scan finds changes, a tampered baseline or errors, Sentinel posts a short message to the channels below.
        It sends the folder, the counts and the first changed file names, never file contents. The same message is sent for
        scans started from the command line, and an unchanged problem is only reported once until the folder is clean again.
      </p>
      <p class="hint">
        A webhook URL is a secret: anyone who has it can post to your channel. It is stored in
        <code>alerts.json</code> in the Sentinel state folder (outside your projects and this repository) and is only shown masked.
        Instead of saving it here, you can set <code>SENTINEL_DISCORD_WEBHOOK</code> or <code>SENTINEL_SLACK_WEBHOOK</code>.
      </p>
    </section>

    <section v-if="error" class="card alert">{{ error }}</section>
    <section v-if="notice" class="card ok">{{ notice }}</section>

    <section v-for="c in channels" :key="c.id" class="card">
      <div class="hist-bar">
        <strong>{{ c.label }}</strong>
        <span v-if="state && state.channels[c.id].configured" class="chip chip-job-DONE">CONNECTED</span>
        <span v-else class="chip chip-job-QUEUED">NOT SET</span>
      </div>
      <p v-if="state && state.channels[c.id].configured" class="sub">
        {{ state.channels[c.id].masked }}
        <template v-if="state.channels[c.id].source === 'env'"> &middot; set by an environment variable (edit it there)</template>
      </p>
      <div v-if="!state || state.channels[c.id].source !== 'env'" class="row">
        <input v-model="urls[c.id]" type="password" autocomplete="off" class="input" :placeholder="c.placeholder" />
        <button class="btn btn-primary" :disabled="busy || !urls[c.id]" @click="save(c.id)">Save</button>
        <button class="btn btn-danger" :disabled="busy || !(state && state.channels[c.id].configured)" @click="remove(c.id)">Remove</button>
      </div>
      <div class="row" style="margin-top:8px">
        <button class="btn" :disabled="busy || !(state && state.channels[c.id].configured)" @click="test(c.id)">Send test message</button>
      </div>
      <p class="hint">{{ c.help }}</p>
    </section>

    <section class="card">
      <strong>Automatic checks</strong>
      <div class="row" style="margin-top:8px">
        <label>Check every tracked folder
          <select v-model.number="poll" :disabled="busy || !state" @change="savePoll" class="input" style="min-width:0">
            <option v-for="m in (state ? state.poll_choices : [0])" :key="m" :value="m">{{ label(m) }}</option>
          </select>
        </label>
        <button class="btn" :disabled="busy" @click="checkNow">Check all now</button>
      </div>
      <p class="hint">
        Checks run as normal jobs (see the Jobs tab) and re-hash every file, so use a longer interval for large folders.
        They only run while the backend window is open.
        <template v-if="state && state.last_cycle_at">Last automatic check: {{ new Date(state.last_cycle_at).toLocaleString() }}.</template>
        <template v-if="state && state.next_cycle_at"> Next one is due: {{ new Date(state.next_cycle_at).toLocaleString() }} (right after the backend starts, if that time has passed).</template>
      </p>
    </section>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from "vue";
import { api } from "../api/client.js";

const channels = [
  { id: "discord", label: "Discord", placeholder: "https://discord.com/api/webhooks/...", help: "Create one in Discord: channel settings > Integrations > Webhooks > New Webhook > Copy Webhook URL." },
  { id: "slack", label: "Slack", placeholder: "https://hooks.slack.com/services/...", help: "Create one in Slack: api.slack.com/apps > your app > Incoming Webhooks > Add New Webhook to Workspace." },
];

const state = ref(null);
const urls = reactive({ discord: "", slack: "" });
const poll = ref(0);
const busy = ref(false);
const error = ref(null);
const notice = ref(null);

function label(m) {
  if (m === 0) return "never (only when I click Verify)";
  if (m === 1440) return "every 24 hours (daily)";
  if (m >= 60) return `every ${m / 60} hours`;
  return `every ${m} minute${m === 1 ? "" : "s"}`;
}

function apply(data) {
  state.value = data;
  poll.value = data.poll_minutes;
}

async function load() {
  try {
    apply((await api.alerts()).data);
  } catch (e) {
    error.value = e.message;
  }
}

async function act(fn, okMessage) {
  busy.value = true;
  error.value = null;
  notice.value = null;
  try {
    const message = await fn();
    notice.value = okMessage || message;
  } catch (e) {
    error.value = e.message;
  }
  busy.value = false;
}

const save = (id) => act(async () => {
  apply((await api.saveAlerts({ [id + "_url"]: urls[id] })).data);
  urls[id] = "";
}, "Saved. Use the test button to check it.");

const remove = (id) => act(async () => {
  apply((await api.saveAlerts({ [id + "_url"]: "" })).data);
}, "Removed.");

const test = (id) => act(async () => (await api.testAlert(id)).data.message, "Test message sent. Check your channel.");

const savePoll = () => act(async () => {
  apply((await api.saveAlerts({ poll_minutes: poll.value })).data);
}, poll.value ? "Automatic checks enabled." : "Automatic checks turned off.");

const checkNow = () => act(async () => {
  const n = (await api.checkNow()).data.jobs_started;
  await load();
  return n ? `Started ${n} check${n === 1 ? "" : "s"}. Progress is in the Jobs tab.` : "Nothing to check: no tracked folder with a baseline is idle.";
});

onMounted(load);
</script>
