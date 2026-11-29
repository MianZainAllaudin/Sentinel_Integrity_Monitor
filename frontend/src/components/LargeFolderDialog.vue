<template>
  <div class="overlay" @click.self="$emit('cancel')">
    <div class="dlg-body big">
      <h2>This folder is large</h2>
      <p class="path">{{ warning.root }}</p>

      <div class="dlg-scroll">
        <ul class="reasons">
          <li v-for="r in warning.assessment.reasons" :key="r">{{ r }}</li>
        </ul>
        <p class="meta">
          Found {{ warning.estimate.files.toLocaleString() }}<template v-if="!warning.estimate.complete">+</template> files,
          {{ size(warning.estimate.bytes) }}. A baseline hashes every file, which can take a long time.
          Untick the folders you do not want monitored; they are added to
          <code>.sentinelignore</code> in this folder, so the command line and CI follow the same rules.
        </p>

        <div class="dt-head">
          <span>Folder (ticked = monitored)</span>
          <span class="dt-tools">
            <button class="link" @click="setAll(true)">Tick all</button>
            <button class="link" @click="setAll(false)">Untick all</button>
          </span>
        </div>
        <ul class="dt-list">
          <DirTreeNode v-for="n in nodes" :key="n.path" :node="n" :root="warning.root" />
          <li v-if="rootFiles" class="dt-note">Plus {{ rootFiles.files.toLocaleString() }} loose files directly in this folder (always monitored).</li>
        </ul>

        <p v-if="warning.estimate.default_skipped.length" class="meta">
          {{ warning.estimate.default_skipped.length }} folders are skipped automatically
          (<span v-for="(s, i) in skippedPreview" :key="s">{{ s }}<template v-if="i < skippedPreview.length - 1">, </template></span><template v-if="warning.estimate.default_skipped.length > skippedPreview.length">, …</template>).
        </p>
      </div>

      <p class="dt-sum">
        <template v-if="ignored.length">{{ ignored.length }} folder{{ ignored.length === 1 ? "" : "s" }} will be ignored.</template>
        <template v-else>Nothing will be ignored.</template>
        <span v-if="busy" class="meta"> Saving…</span>
      </p>
      <div class="dlg-actions">
        <button class="btn" :disabled="busy" @click="$emit('cancel')">Cancel</button>
        <button class="btn btn-primary" :disabled="busy" @click="go">
          {{ ignored.length ? "Ignore selected and continue" : "Continue with everything" }}
        </button>
      </div>
    </div>
  </div>
</template>

<script setup>
import { computed, reactive, ref } from "vue";
import DirTreeNode from "./DirTreeNode.vue";

const props = defineProps({ warning: { type: Object, required: true } });
const emit = defineEmits(["confirm", "cancel"]);

const suggested = new Set((props.warning.assessment.suggestions || []).map((s) => s.replace(/\/$/, "")));
const nodes = reactive(
  props.warning.estimate.top_dirs
    .filter((d) => d.path !== ".")
    .map((d) => ({
      path: d.path, name: d.path, files: d.files, bytes: d.bytes,
      partial: !props.warning.estimate.complete,
      checked: !suggested.has(d.path), open: false, loading: false, children: null, error: null,
    })),
);
const rootFiles = computed(() => props.warning.estimate.top_dirs.find((d) => d.path === "."));
const skippedPreview = computed(() => props.warning.estimate.default_skipped.slice(0, 3).map((s) => s.split("/").pop()));
const busy = ref(false);

// An unticked folder is ignored as a whole, so its sub-folders add nothing.
function collect(list, out) {
  for (const n of list) {
    if (!n.checked) out.push(n.path);
    else if (n.children) collect(n.children, out);
  }
  return out;
}
const ignored = computed(() => collect(nodes, []));

function setAll(value) {
  nodes.forEach((n) => { n.checked = value; });
}

function go() {
  busy.value = true;
  emit("confirm", ignored.value);
}

function size(n) {
  if (n >= 1073741824) return (n / 1073741824).toFixed(1) + " GB";
  return (n / 1048576).toFixed(n >= 10485760 ? 0 : 1) + " MB";
}
</script>

<style>
.overlay .dlg-body.big { width: min(680px, 94vw); max-width: none; max-height: 88vh; display: flex; flex-direction: column; padding: 20px 22px; overflow: hidden; }
.dlg-body.big .dlg-scroll { overflow-y: auto; flex: 1 1 auto; min-height: 0; padding-right: 4px; }
.dlg-body.big h2 { margin: 0 0 4px; }
.dlg-body .path { word-break: break-all; font-weight: 600; margin: 0 0 8px; }
.dlg-body .reasons { margin: 0 0 8px; padding-left: 18px; color: #92400e; font-size: 0.9rem; }
.dlg-body .meta code { background: #f1f5f9; padding: 1px 4px; border-radius: 4px; }
.dt-head { display: flex; justify-content: space-between; align-items: center; font-size: 0.78rem; color: #6b7280; text-transform: uppercase; letter-spacing: 0.3px; border-bottom: 1px solid #e5e7eb; padding: 6px 2px; margin-top: 8px; }
.dt-tools .link { background: none; border: none; color: #2563eb; cursor: pointer; font-size: 0.8rem; margin-left: 10px; text-transform: none; }
.dt-list, .dt-children { list-style: none; margin: 0; padding: 0; }
.dt-children { margin-left: 22px; border-left: 1px solid #e5e7eb; }
.dt-row { display: flex; align-items: center; gap: 8px; padding: 5px 2px; border-bottom: 1px solid #f1f5f9; font-size: 0.9rem; }
.dt-label { display: flex; align-items: center; gap: 8px; flex: 1 1 auto; min-width: 0; cursor: pointer; }
.dt-name { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.dt-num { flex: 0 0 auto; width: 96px; text-align: right; color: #6b7280; font-size: 0.82rem; }
.dt-twisty { width: 22px; border: none; background: none; cursor: pointer; color: #6b7280; padding: 0; }
.dt-off .dt-name, .dt-off .dt-num { text-decoration: line-through; opacity: 0.55; }
.dt-note { padding: 6px 4px; font-size: 0.82rem; color: #6b7280; }
.dt-err { color: #b91c1c; }
.dt-sum { margin: 10px 0 0; font-size: 0.9rem; font-weight: 600; }
.dlg-body.big .dlg-actions { margin-top: 10px; }
</style>
