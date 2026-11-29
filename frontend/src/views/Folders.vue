<template>
  <div class="page">
    <h1>Tracked Folders</h1>

    <section class="card">
      <div class="row">
        <input v-model="newRoot" class="input" placeholder="Folder to track (e.g. D:\Projects\MyApp)" @keyup.enter="track" />
        <button :disabled="busy" @click="pickerOpen = true" class="btn">Browse…</button>
        <button :disabled="busy || !newRoot" @click="track" class="btn btn-primary">Track &amp; Create Baseline</button>
      </div>
      <p class="hint">Each tracked folder has its own baseline, audit log and scan history. The command line uses the same ones.</p>
    </section>

    <section class="card">
      <div class="row">
        <input v-model="remoteUrl" class="input" placeholder="Remote repository URL (https://github.com/owner/repo)" @keyup.enter="trackRemote" />
        <input v-model="remoteBranch" class="input" style="max-width: 180px" placeholder="Branch (default)" @keyup.enter="trackRemote" />
        <button :disabled="busy || !remoteUrl" @click="trackRemote" class="btn btn-primary">Clone &amp; Create Baseline</button>
      </div>
      <p class="hint">Monitors a Git repository on the remote side: Sentinel keeps a local copy, and every check pulls the branch and reports files changed on the remote, or a rewritten history. Private GitHub repositories need a read-only token in the <code>SENTINEL_GITHUB_TOKEN</code> environment variable, set before the backend starts.</p>
    </section>

    <FolderPicker v-if="pickerOpen" :start="newRoot" @select="onPick" @close="pickerOpen = false" />

    <JobProgress v-if="job && isActive(job)" :job="job" @cancel="cancel" />

    <section v-if="error" class="card alert">{{ error }}</section>
    <section v-if="notice" class="card ok">{{ notice }}</section>

    <section class="card">
      <div class="hist-bar">
        <span class="meta">{{ folders.length }} tracked folder{{ folders.length === 1 ? "" : "s" }}</span>
        <button @click="load" :disabled="busy" class="btn">Refresh</button>
      </div>
      <table v-if="folders.length" class="tbl">
        <thead><tr><th>Folder</th><th>Last scan</th><th>Status</th><th>Scans</th><th>Actions</th></tr></thead>
        <tbody>
          <tr v-for="f in folders" :key="f.id">
            <td>
              <div v-if="f.remote"><strong>{{ f.remote.url }}</strong> <span class="badge">remote · {{ f.remote.branch }}</span></div>
              <div v-else>{{ f.root_path }}</div>
              <div class="sub" v-if="f.remote">commit {{ (f.remote.baseline_commit || "").slice(0, 7) || "—" }}<template v-if="f.remote.latest_commit && f.remote.latest_commit !== f.remote.baseline_commit"> → {{ f.remote.latest_commit.slice(0, 7) }} (not yet accepted)</template></div>
              <div class="sub" v-if="f.remote">local copy: {{ f.root_path }}</div>
              <div class="sub" v-if="!f.root_exists">folder not found on disk</div>
              <div class="sub" v-else-if="!f.has_baseline">baseline file missing</div>
              <div class="sub">state: {{ f.state_dir }}</div>
              <div class="sub" v-if="f.remote">CLI: <code>sentinel verify {{ f.remote.url }} --branch {{ f.remote.branch }}</code></div>
              <div class="sub" v-else>CLI: <code>sentinel verify "{{ f.root_path }}"</code></div>
            </td>
            <td>{{ f.last_scan ? fmt(f.last_scan.completed_at) : "—" }}</td>
            <td>
              <span v-if="f.last_scan" class="badge" :class="`badge-${f.last_scan.status}`">{{ f.last_scan.status }}</span>
              <span v-else class="meta">not scanned yet</span>
            </td>
            <td>{{ f.scan_count }}</td>
            <td class="acts">
              <button :disabled="busy" @click="verify(f)" class="btn">Verify</button>
              <button :disabled="busy" @click="ask('rebaseline', f)" class="btn">Re-baseline</button>
              <button :disabled="busy" @click="ask('untrack', f)" class="btn btn-danger">Stop tracking</button>
            </td>
          </tr>
        </tbody>
      </table>
      <p v-else-if="!busy" class="empty">No tracked folders yet. Enter a folder above to start tracking it.</p>
    </section>

    <div v-if="pending" class="overlay" @click.self="pending = null">
      <div class="dlg-body">
        <h2>{{ pending.kind === "untrack" ? "Stop tracking" : "Re-baseline" }}</h2>
        <p v-if="pending.kind === 'untrack'">Stop tracking <strong>{{ pending.folder.root_path }}</strong>? It disappears from this list, but its baseline, audit log and history stay on disk.</p>
        <p v-else>Replace the baseline of <strong>{{ pending.folder.root_path }}</strong> with the folder's current contents? Changes made since the last baseline are accepted without review. This is recorded in the audit log.</p>
        <div class="dlg-actions">
          <button @click="pending = null" class="btn">Cancel</button>
          <button @click="confirm" class="btn btn-danger">{{ pending.kind === "untrack" ? "Stop tracking" : "Re-baseline" }}</button>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted } from "vue";
import { api } from "../api/client.js";
import FolderPicker from "../components/FolderPicker.vue";
import JobProgress from "../components/JobProgress.vue";
import { useJobRunner, isActive } from "../composables/jobRunner.js";

const { job, run: runJob, runRemote, cancel } = useJobRunner();
const remoteUrl = ref("");
const remoteBranch = ref("");

const folders = ref([]);
const newRoot = ref("");
const busy = ref(false);
const error = ref(null);
const notice = ref(null);
const pending = ref(null);
const pickerOpen = ref(false);

function onPick(path) {
  newRoot.value = path;
  pickerOpen.value = false;
}

function fmt(ts) {
  const d = new Date(ts);
  return isNaN(d) ? ts : d.toLocaleString();
}

async function load() {
  busy.value = true;
  try {
    const data = await api.folders();
    folders.value = data.data.folders || [];
  } catch (e) {
    folders.value = [];
    error.value = e.message;
  } finally {
    busy.value = false;
  }
}

async function run(action, okMessage) {
  busy.value = true;
  error.value = null;
  notice.value = null;
  try {
    const message = await action();
    notice.value = okMessage || message;
  } catch (e) {
    error.value = e.message;
  }
  busy.value = false;
  await load();
}

// Runs a backend job; returns null when the user backed out, throws on failure.
async function jobFor(kind, root) {
  const j = await runJob(kind, root);
  if (!j) return null;
  if (j.status === "CANCELLED") throw new Error("Cancelled. Nothing was changed.");
  if (j.status === "FAILED") throw new Error(j.message);
  if (j.result && j.result.success === false) throw new Error(j.result.message);
  return j;
}

function track() {
  const root = newRoot.value.trim();
  if (!root) return;
  run(async () => {
    const j = await jobFor("init", root);
    if (!j) return "Cancelled.";
    newRoot.value = "";
    return "Folder tracked and baseline created.";
  });
}

function trackRemote() {
  const url = remoteUrl.value.trim();
  if (!url) return;
  run(async () => {
    const j = await runRemote(url, remoteBranch.value.trim());
    if (j.status === "CANCELLED") throw new Error("Cancelled. Nothing was changed.");
    if (j.status === "FAILED") throw new Error(j.message);
    if (j.result && j.result.success === false) throw new Error(j.result.message);
    remoteUrl.value = "";
    remoteBranch.value = "";
    return "Repository cloned and baseline created.";
  });
}

function verify(f) {
  run(async () => {
    const j = await jobFor("verify", f.root_path);
    return j ? `${f.root_path}: ${j.result.scan_status}` : "Cancelled.";
  });
}

function ask(kind, folder) {
  pending.value = { kind, folder };
}

function confirm() {
  const { kind, folder } = pending.value;
  pending.value = null;
  if (kind === "untrack") run(() => api.untrack(folder.id), "Stopped tracking " + folder.root_path);
  else run(async () => {
    const j = await jobFor("init", folder.root_path);
    return j ? "Baseline replaced for " + folder.root_path : "Cancelled.";
  });
}

onMounted(load);
</script>

<style>
.row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
.sub { color: #6b7280; font-size: 0.78rem; margin-top: 2px; word-break: break-all; }
.sub code { background: #f1f5f9; padding: 1px 4px; border-radius: 4px; }
.acts { white-space: nowrap; }
.acts .btn { margin-right: 6px; }
.ok { background: #f0fdf4; border-color: #bbf7d0; color: #166534; }
</style>
