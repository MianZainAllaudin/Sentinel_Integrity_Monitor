const BASE = import.meta.env.VITE_API_BASE || "http://localhost:8000";

async function request(path, opts = {}) {
  const res = await fetch(BASE + path, {
    headers: { "Content-Type": "application/json", ...opts.headers },
    ...opts,
  });
  let data = {};
  try { data = await res.json(); } catch { /* ignore */ }
  if (!res.ok) {
    const outdated = res.status === 404 && !(data && data.error && data.error.code);
    const msg = (data && data.error && data.error.message)
      || (outdated ? "The backend does not know this request (404). Restart run_backend.bat so it loads the latest code." : `HTTP ${res.status}`);
    const err = new Error(msg);
    err.code = data && data.error && data.error.code;
    err.details = data && data.error;
    throw err;
  }
  return data;
}

export const api = {
  health: () => request("/api/v1/health"),
  status: () => request("/api/v1/status"),
  scan: (root) => request("/api/v1/scans", { method: "POST", body: JSON.stringify({ root_path: root }) }),
  accept: (scanId, confirm) => request("/api/v1/accept", { method: "POST", body: JSON.stringify({ scan_id: scanId, confirm }) }),
  scans: (folderId) => request("/api/v1/scans" + (folderId ? "?folder_id=" + encodeURIComponent(folderId) : "")),
  scanDetail: (id) => request("/api/v1/scans/" + encodeURIComponent(id)),
  clearScans: (folderId) => request("/api/v1/scans" + (folderId ? "?folder_id=" + encodeURIComponent(folderId) : ""), { method: "DELETE" }),
  browse: (path) => request("/api/v1/fs/list" + (path ? "?path=" + encodeURIComponent(path) : "")),
  folders: () => request("/api/v1/folders"),
  untrack: (id) => request("/api/v1/folders/" + encodeURIComponent(id), { method: "DELETE" }),
  estimate: (root, subpath = "", maxDirs = 200) => request("/api/v1/estimate", { method: "POST", body: JSON.stringify({ root_path: root, subpath, max_dirs: maxDirs }) }),
  addIgnore: (root, folders) => request("/api/v1/ignore-rules", { method: "POST", body: JSON.stringify({ root_path: root, folders }) }),
  startJob: (kind, root, confirmLarge) => request("/api/v1/jobs", { method: "POST", body: JSON.stringify({ kind, root_path: root, confirm_large: !!confirmLarge }) }),
  jobs: () => request("/api/v1/jobs"),
  job: (id) => request("/api/v1/jobs/" + encodeURIComponent(id)),
  cancelJob: (id) => request("/api/v1/jobs/" + encodeURIComponent(id) + "/cancel", { method: "POST" }),
  keyStatus: () => request("/api/v1/key"),
  createKey: (fromEnv, overwrite) => request("/api/v1/key", { method: "POST", body: JSON.stringify({ from_env: !!fromEnv, overwrite: !!overwrite }) }),
  addRemote: (url, branch) => request("/api/v1/remotes", { method: "POST", body: JSON.stringify({ url, branch: branch || "" }) }),
  clearJobs: () => request("/api/v1/jobs", { method: "DELETE" }),
  alerts: () => request("/api/v1/alerts"),
  saveAlerts: (body) => request("/api/v1/alerts", { method: "PUT", body: JSON.stringify(body) }),
  testAlert: (channel) => request("/api/v1/alerts/test", { method: "POST", body: JSON.stringify({ channel }) }),
  checkNow: () => request("/api/v1/alerts/check-now", { method: "POST" }),
  init: (root) => request("/api/v1/baselines", { method: "POST", body: JSON.stringify({ root_path: root }) }),
};
