<template>
  <div class="page">
    <h1>Signing Key</h1>

    <section class="card">
      <p class="hint" style="margin-top:0">
        Every baseline is signed with a secret key (HMAC-SHA256), and every scan checks that signature first. Anyone who can read
        the key can forge a baseline that hides their changes, so the key must not sit in plain text.
        Here the key is encrypted by Windows for your user account (DPAPI) and saved in the Sentinel state folder.
        Only the same Windows user on this computer can decrypt it, with no password to type, so the dashboard, the command line and
        the daily check keep working on their own. The key is never shown, sent to the browser or written to logs.
      </p>
      <p class="hint">
        Limits: code running as your own signed-in Windows user can still ask Windows to decrypt it, and the running backend holds the key in memory.
      </p>
    </section>

    <section v-if="error" class="card alert">{{ error }}</section>
    <section v-if="notice" class="card ok">{{ notice }}</section>

    <section class="card" v-if="st">
      <div class="hist-bar">
        <strong>Key in use</strong>
        <span v-if="st.source === 'file'" class="chip chip-job-DONE">PROTECTED FILE</span>
        <span v-else-if="st.source === 'env'" class="chip chip-sev-MEDIUM">ENVIRONMENT VARIABLE</span>
        <span v-else class="chip chip-DELETED">NO KEY</span>
      </div>
      <p class="sub">Protected file: {{ st.file_path }} &middot; {{ st.file_exists ? (st.file_readable ? "present and readable" : "present but NOT readable (different Windows user or damaged)") : "not created" }}</p>
      <p class="sub">Environment variable SENTINEL_HMAC_KEY: {{ st.env_set ? "set (takes priority over the file)" : "not set" }}</p>

      <p v-if="st.env_set && st.file_exists" class="hint">
        The environment variable still takes priority, so the key is still readable in plain text in your user settings. Remove it so only the protected file is used:
        <code>reg delete "HKCU\Environment" /v SENTINEL_HMAC_KEY /f</code>, then restart the backend from a new window.
      </p>

      <div class="row" style="margin-top: 12px" v-if="!st.dpapi_supported">
        <span class="meta">Protected storage needs Windows. On this system keep using SENTINEL_HMAC_KEY.</span>
      </div>
      <div class="row" style="margin-top: 12px" v-else>
        <button v-if="st.env_set && !st.file_exists" :disabled="busy" @click="create(true, false)" class="btn btn-primary">Protect my current key (keeps existing baselines valid)</button>
        <button v-if="!st.env_set && !st.file_exists" :disabled="busy" @click="create(false, false)" class="btn btn-primary">Generate protected key</button>
        <button v-if="st.file_exists" :disabled="busy" @click="confirmReplace = true" class="btn btn-danger">Replace key&hellip;</button>
      </div>
    </section>

    <div v-if="confirmReplace" class="overlay" @click.self="confirmReplace = false">
      <div class="dlg-body">
        <h2>Replace the signing key</h2>
        <p>A new key makes <strong>every existing baseline fail verification</strong> (BASELINE_INVALID) until each folder is re-baselined. Only do this if the old key may have leaked.</p>
        <div class="dlg-actions">
          <button @click="confirmReplace = false" class="btn">Cancel</button>
          <button @click="create(false, true)" class="btn btn-danger">Replace key</button>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, onMounted } from "vue";
import { api } from "../api/client.js";

const st = ref(null);
const busy = ref(false);
const error = ref(null);
const notice = ref(null);
const confirmReplace = ref(false);

async function load() {
  try {
    st.value = (await api.keyStatus()).data;
  } catch (e) {
    error.value = e.message;
  }
}

async function create(fromEnv, overwrite) {
  confirmReplace.value = false;
  busy.value = true;
  error.value = null;
  notice.value = null;
  try {
    st.value = (await api.createKey(fromEnv, overwrite)).data;
    notice.value = fromEnv
      ? "Your current key is now stored encrypted. Existing baselines stay valid."
      : overwrite
        ? "New key created. Re-baseline each folder."
        : "Protected key created. New baselines will be signed with it.";
  } catch (e) {
    error.value = e.message;
  }
  busy.value = false;
}

onMounted(load);
</script>
