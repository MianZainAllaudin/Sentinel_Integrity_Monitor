<template>
  <li class="dt-item">
    <div class="dt-row" :class="{ 'dt-off': !node.checked || inheritedOff }">
      <button class="dt-twisty" :disabled="inheritedOff" :title="node.open ? 'Collapse' : 'Show sub-folders'" @click="toggleOpen">
        {{ node.open ? "▾" : "▸" }}
      </button>
      <label class="dt-label">
        <input type="checkbox" v-model="node.checked" :disabled="inheritedOff" />
        <span class="dt-name">{{ node.name }}</span>
      </label>
      <span class="dt-num">{{ node.files.toLocaleString() }}<template v-if="node.partial">+</template> files</span>
      <span class="dt-num">{{ size(node.bytes) }}</span>
    </div>
    <ul v-if="node.open" class="dt-children">
      <li v-if="node.loading" class="dt-note">Counting…</li>
      <li v-else-if="node.error" class="dt-note dt-err">{{ node.error }}</li>
      <li v-else-if="node.children && !node.children.length" class="dt-note">No sub-folders.</li>
      <DirTreeNode
        v-for="c in node.children || []"
        :key="c.path"
        :node="c"
        :root="root"
        :inherited-off="inheritedOff || !node.checked"
      />
    </ul>
  </li>
</template>

<script setup>
import { api } from "../api/client.js";

const props = defineProps({
  node: { type: Object, required: true },
  root: { type: String, required: true },
  inheritedOff: { type: Boolean, default: false },
});

function size(n) {
  if (n >= 1073741824) return (n / 1073741824).toFixed(1) + " GB";
  return (n / 1048576).toFixed(n >= 10485760 ? 0 : 1) + " MB";
}

async function toggleOpen() {
  const n = props.node;
  n.open = !n.open;
  if (!n.open || n.children || n.loading) return;
  n.loading = true;
  try {
    const res = await api.estimate(props.root, n.path, 200);
    const est = res.data.estimate;
    n.children = est.top_dirs
      .filter((d) => d.path !== ".")
      .map((d) => ({
        path: d.path, name: d.path.split("/").pop(), files: d.files, bytes: d.bytes,
        partial: !est.complete, checked: true, open: false, loading: false, children: null, error: null,
      }));
  } catch (e) {
    n.error = e.message;
  } finally {
    n.loading = false;
  }
}
</script>
