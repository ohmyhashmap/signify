<script setup lang="ts">
import { onBeforeUnmount, onMounted } from 'vue'

defineProps<{ title: string; confirmText: string; danger?: boolean; confirmDisabled?: boolean; busy?: boolean }>()
const emit = defineEmits<{ confirm: []; cancel: [] }>()

function onKey(e: KeyboardEvent) {
  if (e.key === 'Escape') emit('cancel')
}
onMounted(() => window.addEventListener('keydown', onKey))
onBeforeUnmount(() => window.removeEventListener('keydown', onKey))
</script>

<template>
  <div class="fixed inset-0 z-40 flex items-center justify-center bg-black/50 p-4" @click.self="emit('cancel')">
    <div role="dialog" aria-modal="true" :aria-label="title" class="w-full max-w-lg rounded-lg bg-white p-6 shadow-xl">
      <h2 class="text-lg font-semibold text-navy-900">{{ title }}</h2>
      <div class="mt-3 text-sm text-slate-700"><slot /></div>
      <div class="mt-6 flex justify-end gap-3">
        <button class="rounded-md border border-slate-300 px-4 py-2 text-sm hover:bg-slate-50" @click="emit('cancel')">Batal</button>
        <button
          :disabled="confirmDisabled || busy"
          class="rounded-md px-4 py-2 text-sm font-medium text-white disabled:opacity-50"
          :class="danger ? 'bg-danger hover:opacity-90' : 'bg-navy-900 hover:bg-navy-700'"
          @click="emit('confirm')"
        >
          {{ busy ? 'Memproses…' : confirmText }}
        </button>
      </div>
    </div>
  </div>
</template>
