<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { getDashboard, type DashboardData } from '@/services/activities'
import { useAuthStore } from '@/stores/auth'
import { actionLabel, fmtDateTime } from '@/utils/activity'

const auth = useAuthStore()
const data = ref<DashboardData | null>(null)
const state = ref<'loading' | 'ready' | 'error'>('loading')

async function load() {
  state.value = 'loading'
  try {
    data.value = await getDashboard()
    state.value = 'ready'
  } catch {
    state.value = 'error'
  }
}
onMounted(load)

const actions = [
  { to: '/keys', label: 'Generate Key', hint: 'Buat pasangan kunci ECDSA' },
  { to: '/sign', label: 'Sign Document', hint: 'Tandatangani dokumen' },
  { to: '/verify', label: 'Verify Document', hint: 'Periksa keaslian dokumen' },
  { to: '/directory', label: 'View Public Keys', hint: 'Jelajahi direktori kunci' },
]
</script>

<template>
  <section class="mx-auto max-w-5xl space-y-8">
    <header>
      <h1 class="text-2xl font-semibold text-navy-900">Dashboard</h1>
      <p class="mt-1 text-slate-600">Selamat datang, {{ auth.user?.fullName }}. Ringkasan aktivitas akun Anda.</p>
    </header>

    <p v-if="state === 'loading'" class="text-slate-500">Memuat…</p>
    <div v-else-if="state === 'error'" class="rounded-lg border border-red-200 bg-white p-6">
      <p class="text-danger">Gagal memuat dashboard.</p>
      <button class="mt-3 rounded bg-accent px-4 py-2 text-white hover:opacity-90" @click="load">Coba lagi</button>
    </div>

    <template v-else-if="data">
      <div class="grid grid-cols-2 gap-4 lg:grid-cols-5">
        <div class="rounded-lg border border-slate-200 bg-white p-4 shadow-sm">
          <p class="text-sm text-slate-500">Dokumen ditandatangani</p>
          <p class="mt-1 text-3xl font-semibold text-navy-900">{{ data.stats.documentsSigned }}</p>
        </div>
        <div class="rounded-lg border border-slate-200 bg-white p-4 shadow-sm">
          <p class="text-sm text-slate-500">Dokumen diverifikasi</p>
          <p class="mt-1 text-3xl font-semibold text-navy-900">{{ data.stats.documentsVerified }}</p>
        </div>
        <div class="rounded-lg border border-slate-200 bg-white p-4 shadow-sm">
          <p class="text-sm text-slate-500">Public key</p>
          <p class="mt-1 text-3xl font-semibold text-navy-900">{{ data.stats.publicKeys }}</p>
          <p class="text-xs text-slate-500">{{ data.stats.activeKeys }} aktif</p>
        </div>
        <div class="rounded-lg border border-green-200 bg-white p-4 shadow-sm">
          <p class="text-sm text-slate-500">Verifikasi berhasil</p>
          <p class="mt-1 text-3xl font-semibold text-success">{{ data.stats.verificationsValid }}</p>
        </div>
        <div class="rounded-lg border border-red-200 bg-white p-4 shadow-sm">
          <p class="text-sm text-slate-500">Verifikasi gagal</p>
          <p class="mt-1 text-3xl font-semibold text-danger">{{ data.stats.verificationsInvalid }}</p>
        </div>
      </div>

      <div>
        <h2 class="font-semibold text-navy-900">Aksi cepat</h2>
        <div class="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <RouterLink v-for="a in actions" :key="a.to" :to="a.to" class="rounded-lg bg-navy-900 p-4 text-white transition hover:bg-navy-700">
            <span class="block font-medium">{{ a.label }}</span>
            <span class="mt-1 block text-sm text-slate-300">{{ a.hint }}</span>
          </RouterLink>
        </div>
      </div>

      <div class="rounded-lg border border-slate-200 bg-white p-6 shadow-sm">
        <div class="flex items-center justify-between">
          <h2 class="font-semibold text-navy-900">Aktivitas terbaru</h2>
          <RouterLink to="/history" class="text-sm text-accent hover:underline">Lihat semua</RouterLink>
        </div>
        <p v-if="!data.recent.length" class="mt-4 text-slate-500">Belum ada aktivitas. Mulai dengan membuat kunci di <RouterLink to="/keys" class="text-accent hover:underline">Key Management</RouterLink>.</p>
        <ul v-else class="mt-4 divide-y divide-slate-100">
          <li v-for="a in data.recent" :key="a.id" class="flex flex-wrap items-center justify-between gap-2 py-2 text-sm">
            <span>
              <span class="font-medium">{{ actionLabel(a.action) }}</span>
              <span v-if="a.refFilename" class="ml-2 break-all text-slate-500">{{ a.refFilename }}</span>
            </span>
            <span class="flex items-center gap-3">
              <span class="rounded px-2 py-0.5 text-xs" :class="a.status === 'SUCCESS' ? 'bg-green-100 text-success' : 'bg-red-100 text-danger'">{{ a.status === 'SUCCESS' ? 'Berhasil' : 'Gagal' }}</span>
              <span class="text-slate-500">{{ fmtDateTime(a.createdAt) }}</span>
            </span>
          </li>
        </ul>
      </div>
    </template>
  </section>
</template>
