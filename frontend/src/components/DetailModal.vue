<script setup lang="ts">
import { onBeforeUnmount, onMounted } from 'vue'

defineProps<{ title: string }>()
const emit = defineEmits<{ close: [] }>()
const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') emit('close') }
onMounted(() => window.addEventListener('keydown', onKey))
onBeforeUnmount(() => window.removeEventListener('keydown', onKey))
</script>

<template>
  <div class="fixed inset-0 z-40 flex items-center justify-center bg-black/50 p-4" @click.self="emit('close')">
    <div role="dialog" aria-modal="true" :aria-label="title" class="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-lg bg-white p-6 shadow-xl">
      <div class="flex items-start justify-between gap-4">
        <h2 class="text-lg font-semibold text-navy-900">{{ title }}</h2>
        <button class="text-slate-500 hover:text-slate-800" aria-label="Tutup" @click="emit('close')">✕</button>
      </div>
      <div class="mt-4"><slot /></div>
    </div>
  </div>
</template>
