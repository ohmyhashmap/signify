<script setup lang="ts">
import { useToastStore } from '@/stores/toast'
const toast = useToastStore()
</script>

<template>
  <div class="pointer-events-none fixed right-4 top-4 z-50 flex w-80 max-w-[calc(100vw-2rem)] flex-col gap-2" aria-live="polite">
    <div
      v-for="t in toast.items"
      :key="t.id"
      class="pointer-events-auto flex items-start justify-between gap-3 rounded-md px-4 py-3 text-sm text-white shadow-lg"
      :class="t.type === 'success' ? 'bg-success' : 'bg-danger'"
      role="status"
    >
      <span>{{ t.text }}</span>
      <button class="opacity-80 hover:opacity-100" aria-label="Tutup" @click="toast.dismiss(t.id)">✕</button>
    </div>
  </div>
</template>
