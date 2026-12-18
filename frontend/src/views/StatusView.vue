<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { api } from '@/services/api'

interface Health { status: string; database: string; time: string }

type State = 'loading' | 'ok' | 'error'
const state = ref<State>('loading')
const data = ref<Health | null>(null)
const message = ref('')

async function check() {
  state.value = 'loading'
  try {
    data.value = await api<Health>('/health')
    state.value = 'ok'
  } catch {
    state.value = 'error'
    message.value = 'Backend tidak dapat dihubungi atau database tidak tersedia.'
  }
}
onMounted(check)
</script>

<template>
  <section class="mx-auto max-w-2xl">
    <h1 class="text-2xl font-semibold text-navy-900">Status Sistem</h1>
    <p class="mt-1 text-slate-600">Memeriksa koneksi frontend → backend → PostgreSQL.</p>

    <div class="mt-6 rounded-lg border border-slate-200 bg-white p-6 shadow-sm">
      <p v-if="state === 'loading'" class="text-slate-500">Memeriksa…</p>

      <div v-else-if="state === 'ok' && data" class="space-y-2">
        <p class="font-medium text-success">Semua komponen berjalan</p>
        <dl class="grid grid-cols-[8rem_1fr] gap-y-1 text-sm">
          <dt class="text-slate-500">Backend</dt><dd>{{ data.status }}</dd>
          <dt class="text-slate-500">Database</dt><dd>{{ data.database }}</dd>
          <dt class="text-slate-500">Waktu server</dt><dd>{{ data.time }}</dd>
        </dl>
      </div>

      <div v-else class="space-y-3">
        <p class="font-medium text-danger">{{ message }}</p>
        <button class="rounded bg-accent px-4 py-2 text-white hover:opacity-90" @click="check">Coba lagi</button>
      </div>
    </div>
  </section>
</template>
