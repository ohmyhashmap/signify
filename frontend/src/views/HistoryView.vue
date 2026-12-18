<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { listActivities, type ActivityRecord } from '@/services/activities'
import { ACTION_LABELS, actionLabel, endExclusiveLocalDayISO, fmtDateTime, pageCount, startOfLocalDayISO } from '@/utils/activity'

const from = ref('')
const to = ref('')
const action = ref('')
const status = ref('')
const q = ref('')
const page = ref(1)
const limit = 20
const items = ref<ActivityRecord[]>([])
const total = ref(0)
const state = ref<'loading' | 'ready' | 'error'>('loading')

let seq = 0
async function load() {
  const mine = ++seq
  state.value = 'loading'
  try {
    const r = await listActivities({
      from: startOfLocalDayISO(from.value), to: endExclusiveLocalDayISO(to.value),
      action: action.value, status: status.value, q: q.value.trim(), page: page.value, limit,
    })
    if (mine !== seq) return
    items.value = r.activities
    total.value = r.total
    state.value = 'ready'
  } catch {
    if (mine === seq) state.value = 'error'
  }
}

let timer: ReturnType<typeof setTimeout> | undefined
watch(q, () => { clearTimeout(timer); timer = setTimeout(() => { page.value = 1; void load() }, 350) })
watch([from, to, action, status], () => { page.value = 1; void load() })
onMounted(load)
onBeforeUnmount(() => clearTimeout(timer))

const pages = computed(() => pageCount(total.value, limit))
const filtered = computed(() => !!(from.value || to.value || action.value || status.value || q.value.trim()))
const rangeInvalid = computed(() => !!from.value && !!to.value && from.value > to.value)
const go = (n: number) => { page.value = Math.min(Math.max(1, n), pages.value); void load() }
function reset() { from.value = ''; to.value = ''; action.value = ''; status.value = ''; q.value = '' }
</script>

<template>
  <section class="mx-auto max-w-5xl space-y-6">
    <header>
      <h1 class="text-2xl font-semibold text-navy-900">Activity History</h1>
      <p class="mt-1 text-slate-600">Riwayat aktivitas akun Anda. Hanya metadata; tidak memuat private key maupun isi dokumen.</p>
    </header>

    <div class="grid gap-3 rounded-lg border border-slate-200 bg-white p-4 shadow-sm sm:grid-cols-2 lg:grid-cols-5">
      <div><label for="from" class="block text-xs text-slate-500">Dari tanggal</label><input id="from" v-model="from" type="date" class="mt-1 w-full rounded-md border border-slate-300 px-2 py-2 text-sm" /></div>
      <div><label for="to" class="block text-xs text-slate-500">Sampai tanggal</label><input id="to" v-model="to" type="date" class="mt-1 w-full rounded-md border border-slate-300 px-2 py-2 text-sm" /></div>
      <div>
        <label for="action" class="block text-xs text-slate-500">Jenis aktivitas</label>
        <select id="action" v-model="action" class="mt-1 w-full rounded-md border border-slate-300 px-2 py-2 text-sm">
          <option value="">Semua</option>
          <option v-for="(label, key) in ACTION_LABELS" :key="key" :value="key">{{ label }}</option>
        </select>
      </div>
      <div>
        <label for="status" class="block text-xs text-slate-500">Status</label>
        <select id="status" v-model="status" class="mt-1 w-full rounded-md border border-slate-300 px-2 py-2 text-sm">
          <option value="">Semua</option><option value="SUCCESS">Berhasil</option><option value="FAILED">Gagal</option>
        </select>
      </div>
      <div><label for="q" class="block text-xs text-slate-500">Nama dokumen</label><input id="q" v-model="q" type="search" maxlength="100" placeholder="mis. kontrak" class="mt-1 w-full rounded-md border border-slate-300 px-2 py-2 text-sm" /></div>
    </div>
    <p v-if="rangeInvalid" role="alert" class="text-sm text-danger">Tanggal awal tidak boleh setelah tanggal akhir.</p>

    <p v-if="state === 'loading' && !items.length" class="text-slate-500">Memuat…</p>
    <div v-else-if="state === 'error'" class="rounded-lg border border-red-200 bg-white p-6">
      <p class="text-danger">Gagal memuat riwayat.</p>
      <button class="mt-3 rounded bg-accent px-4 py-2 text-white" @click="load">Coba lagi</button>
    </div>
    <div v-else-if="!items.length" class="rounded-lg border border-slate-200 bg-white p-8 text-center text-slate-500">
      <p>{{ filtered ? 'Tidak ada aktivitas yang cocok dengan filter.' : 'Belum ada aktivitas tercatat.' }}</p>
      <button v-if="filtered" class="mt-3 text-accent hover:underline" @click="reset">Reset filter</button>
    </div>

    <div v-else class="rounded-lg border border-slate-200 bg-white shadow-sm" :class="state === 'loading' ? 'opacity-60' : ''">
      <div class="overflow-x-auto">
        <table class="w-full min-w-[34rem] text-left text-sm">
          <thead class="border-b border-slate-200 text-slate-500"><tr><th class="px-4 py-3 font-medium">Waktu</th><th class="font-medium">Aktivitas</th><th class="font-medium">Dokumen</th><th class="px-4 font-medium">Status</th></tr></thead>
          <tbody>
            <tr v-for="a in items" :key="a.id" class="border-t border-slate-100">
              <td class="px-4 py-2.5 whitespace-nowrap">{{ fmtDateTime(a.createdAt) }}</td>
              <td>{{ actionLabel(a.action) }}</td>
              <td class="break-all text-slate-600">{{ a.refFilename ?? '—' }}</td>
              <td class="px-4"><span class="rounded px-2 py-0.5 text-xs" :class="a.status === 'SUCCESS' ? 'bg-green-100 text-success' : 'bg-red-100 text-danger'">{{ a.status === 'SUCCESS' ? 'Berhasil' : 'Gagal' }}</span></td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="flex items-center justify-between border-t border-slate-100 px-4 py-3 text-sm text-slate-600">
        <span>{{ total }} aktivitas · halaman {{ page }} dari {{ pages }}</span>
        <span class="flex gap-2">
          <button :disabled="page <= 1" class="rounded border border-slate-300 px-3 py-1 disabled:opacity-40" @click="go(page - 1)">Sebelumnya</button>
          <button :disabled="page >= pages" class="rounded border border-slate-300 px-3 py-1 disabled:opacity-40" @click="go(page + 1)">Berikutnya</button>
        </span>
      </div>
    </div>
  </section>
</template>
