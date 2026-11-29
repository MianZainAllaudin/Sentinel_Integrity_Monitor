import { ref } from "vue";
import { api } from "../api/client.js";

export const ACTIVE = ["QUEUED", "COUNTING", "RUNNING"];
export const isActive = (job) => !!job && ACTIVE.includes(job.status);

// Shared by every view, so a running job, the "checking size" notice and the
// large-folder dialog survive switching tabs.
const job = ref(null);
const running = ref(false);
const checking = ref(false);
const largeWarning = ref(null);

function follow(id, resolve, reject) {
  const tick = async () => {
    try {
      const res = await api.job(id);
      job.value = res.data;
      if (isActive(res.data)) setTimeout(tick, 400);
      else resolve(res.data);
    } catch (e) {
      reject(e);
    }
  };
  tick();
}

function start(kind, root, confirmLarge) {
  checking.value = true;
  return new Promise((resolve, reject) => {
    api.startJob(kind, root, confirmLarge).then(
      (res) => {
        checking.value = false;
        job.value = res.data;
        follow(res.data.id, resolve, reject);
      },
      (e) => {
        checking.value = false;
        if (e.code === "LARGE_FOLDER") largeWarning.value = { ...e.details, kind, root, resolve, reject };
        else reject(e);
      },
    );
  });
}

// Starts an init/verify job and follows it. Resolves with the finished job, with
// null if the user backed out of the large-folder warning, and rejects on request errors.
async function run(kind, root) {
  running.value = true;
  job.value = null;
  try {
    return await start(kind, root, false);
  } finally {
    running.value = false;
  }
}

// Clones a remote repository and baselines it, following the job like any other.
async function runRemote(url, branch) {
  running.value = true;
  job.value = null;
  try {
    const res = await api.addRemote(url, branch);
    job.value = res.data;
    return await new Promise((resolve, reject) => follow(res.data.id, resolve, reject));
  } finally {
    running.value = false;
  }
}

// Optionally saves the unchecked folders as ignore rules first, then starts the job.
async function confirmLarge(ignoreFolders = []) {
  const w = largeWarning.value;
  if (!w) return;
  largeWarning.value = null;
  try {
    if (ignoreFolders.length) await api.addIgnore(w.root, ignoreFolders);
    start(w.kind, w.root, true).then(w.resolve, w.reject);
  } catch (e) {
    w.reject(e);
  }
}

function dismissLarge() {
  const w = largeWarning.value;
  largeWarning.value = null;
  if (w) w.resolve(null);
}

async function cancel() {
  if (job.value && isActive(job.value)) {
    try { await api.cancelJob(job.value.id); } catch { /* already finished */ }
  }
}

export function useJobRunner() {
  return { job, running, checking, largeWarning, run, runRemote, cancel, confirmLarge, dismissLarge };
}
