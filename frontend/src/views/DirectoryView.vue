<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import DetailModal from '@/components/DetailModal.vue'
import { useClipboard } from '@/composables/useClipboard'
import { searchKeys, type PublicKeyRecord } from '@/services/keys'
import { fmtDateTime, pageCount } from '@/utils/activity'
import { formatKeyId } from '@/utils/crypto/ecdsa'
import { fromBase64, pemEncode } from '@/utils/crypto/encoding'
import { downloadText } from '@/utils/download'

const { copy } = useClipboard()

const q = ref('')
const status = ref<'' | 'active' | 'revoked'>('')
const scope = ref<'all' | 'mine'>('all')
const page = ref(1)
const limit = 20
const keys = ref<PublicKeyRecord[]>([])
const total = ref(0)
const state = ref<'loading' | 'ready' | 'error'>('loading')
const selected = ref<PublicKeyRecord | null>(null)

let seq = 0
async function load() {
  const mine = ++seq
  state.value = 'loading'
  try {
    const r = await searchKeys({ scope: scope.value, q: q.value.trim(), status: status.value, page: page.value, limit })
    if (mine !== seq) return // jawaban lama dari pencarian sebelumnya diabaikan
    keys.value = r.keys
    total.value = r.total
    state.value = 'ready'
  } catch {
    if (mine === seq) state.value = 'error'
  }
}

let timer: ReturnType<typeof setTimeout> | undefined
watch(q, () => {
  clearTimeout(timer)
  timer = setTimeout(() => { page.value = 1; void load() }, 350)
})
watch([status, scope], () => { page.value = 1; void load() })
onMounted(load)
onBeforeUnmount(() => clearTimeout(timer))

const pages = computed(() => pageCount(total.value, limit))
const filtered = computed(() => !!q.value.trim() || !!status.value || scope.value === 'mine')
const pemOf = (k: PublicKeyRecord) => pemEncode('PUBLIC KEY', fromBase64(k.publicKeySpki))
const go = (n: number) => { page.value = Math.min(Math.max(1, n), pages.value); void load() }
function resetFilters() { q.value = ''; status.value = ''; scope.value = 'all' }
</script>

<template>
  <section class="mx-auto max-w-5xl space-y-6">
    <header>
      <h1 class="text-2xl font-semibold text-navy-900">Public Key Directory</h1>
      <p class="mt-1 text-slate-600">Public key yang dipublikasikan pengguna SIGNIFY.</p>
    </header>

    <div class="rounded-lg border border-amber-200 bg-amber-50 p-4 text-sm text-amber-900" role="note">
      Keberadaan sebuah public key di sini <strong>tidak membuktikan identitas dunia nyata</strong> pemiliknya. Aplikasi ini hanya memastikan
      pengunggah memegang private key-nya. Email pemilik belum diverifikasi; cocokkan Key ID langsung dengan pemilik lewat jalur lain sebelum mempercayainya.
    </div>

    <div class="grid gap-3 rounded-lg border border-slate-200 bg-white p-4 shadow-sm sm:grid-cols-[1fr_auto_auto]">
      <div>
        <label for="q" class="sr-only">Cari</label>
        <input id="q" v-model="q" type="search" maxlength="100" placeholder="Cari nama pemilik, label, atau awalan Key ID" class="w-full rounded-md border border-slate-300 px-3 py-2 outline-none focus:ring-2 focus:ring-accent" />
      </div>
      <select v-model="scope" aria-label="Cakupan" class="rounded-md border border-slate-300 px-3 py-2">
        <option value="all">Semua pengguna</option>
        <option value="mine">Milik saya</option>
      </select>
      <select v-model="status" aria-label="Status" class="rounded-md border border-slate-300 px-3 py-2">
        <option value="">Semua status</option>
        <option value="active">Aktif</option>
        <option value="revoked">Dicabut</option>
      </select>
    </div>

    <p v-if="state === 'loading' && !keys.length" class="text-slate-500">Memuat…</p>
    <div v-else-if="state === 'error'" class="rounded-lg border border-red-200 bg-white p-6">
      <p class="text-danger">Gagal memuat direktori.</p>
      <button class="mt-3 rounded bg-accent px-4 py-2 text-white" @click="load">Coba lagi</button>
    </div>
    <div v-else-if="!keys.length" class="rounded-lg border border-slate-200 bg-white p-8 text-center text-slate-500">
      <p>{{ filtered ? 'Tidak ada public key yang cocok dengan pencarian.' : 'Belum ada public key yang dipublikasikan.' }}</p>
      <button v-if="filtered" class="mt-3 text-accent hover:underline" @click="resetFilters">Reset filter</button>
      <RouterLink v-else to="/keys" class="mt-3 inline-block text-accent hover:underline">Publikasikan kunci pertama</RouterLink>
    </div>

    <div v-else class="rounded-lg border border-slate-200 bg-white shadow-sm" :class="state === 'loading' ? 'opacity-60' : ''">
      <div class="overflow-x-auto">
        <table class="w-full min-w-[44rem] text-left text-sm">
          <thead class="border-b border-slate-200 text-slate-500">
            <tr>
              <th class="px-4 py-3 font-medium">Pemilik</th><th class="font-medium">Key ID</th><th class="font-medium">Algoritma</th>
              <th class="font-medium">Dipublikasikan</th><th class="font-medium">Status</th><th class="px-4" />
            </tr>
          </thead>
          <tbody>
            <tr v-for="k in keys" :key="k.id" class="border-t border-slate-100">
              <td class="px-4 py-3">
                <span class="font-medium">{{ k.ownerName }}</span><span v-if="k.isMine" class="ml-2 rounded bg-blue-100 px-1.5 py-0.5 text-xs text-accent">Anda</span>
                <span class="block text-xs text-slate-500">{{ k.ownerEmail }} · {{ k.emailVerified ? 'terverifikasi' : 'belum terverifikasi' }}</span>
                <span v-if="k.label" class="block text-xs text-slate-500">{{ k.label }}</span>
              </td>
              <td class="font-mono text-xs" :title="k.keyId">{{ k.keyId.slice(0, 16) }}…</td>
              <td>{{ k.algorithm }} {{ k.curve }}</td>
              <td>{{ fmtDateTime(k.publishedAt) }}</td>
              <td><span class="rounded px-2 py-0.5 text-xs" :class="k.status === 'active' ? 'bg-green-100 text-success' : 'bg-red-100 text-danger'">{{ k.status === 'active' ? 'Aktif' : 'Dicabut' }}</span></td>
              <td class="px-4 text-right"><button class="text-accent hover:underline" @click="selected = k">Detail</button></td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="flex items-center justify-between border-t border-slate-100 px-4 py-3 text-sm text-slate-600">
        <span>{{ total }} kunci · halaman {{ page }} dari {{ pages }}</span>
        <span class="flex gap-2">
          <button :disabled="page <= 1" class="rounded border border-slate-300 px-3 py-1 disabled:opacity-40" @click="go(page - 1)">Sebelumnya</button>
          <button :disabled="page >= pages" class="rounded border border-slate-300 px-3 py-1 disabled:opacity-40" @click="go(page + 1)">Berikutnya</button>
        </span>
      </div>
    </div>

    <DetailModal v-if="selected" title="Detail public key" @close="selected = null">
      <dl class="grid grid-cols-[9rem_1fr] gap-y-2 text-sm">
        <dt class="text-slate-500">Pemilik</dt><dd>{{ selected.ownerName }} <span class="text-slate-500">({{ selected.ownerEmail }}, {{ selected.emailVerified ? 'email terverifikasi' : 'email belum terverifikasi' }})</span></dd>
        <dt class="text-slate-500">Label</dt><dd>{{ selected.label || '—' }}</dd>
        <dt class="text-slate-500">Algoritma</dt><dd>{{ selected.algorithm }} — {{ selected.curve }} (secp256r1)</dd>
        <dt class="text-slate-500">Dipublikasikan</dt><dd>{{ fmtDateTime(selected.publishedAt) }}</dd>
        <dt class="text-slate-500">Status</dt>
        <dd :class="selected.status === 'active' ? 'text-success' : 'text-danger'">{{ selected.status === 'active' ? 'Aktif' : `Dicabut${selected.revokedAt ? ' pada ' + fmtDateTime(selected.revokedAt) : ''}` }}</dd>
        <dt class="text-slate-500">Key ID</dt><dd class="break-all font-mono text-xs">{{ formatKeyId(selected.keyId) }}</dd>
      </dl>
      <div class="mt-4">
        <div class="flex items-center justify-between">
          <label for="pem" class="text-sm font-medium text-slate-700">Public key (SPKI PEM)</label>
          <button class="text-sm text-accent hover:underline" @click="copy(pemOf(selected))">Copy</button>
        </div>
        <textarea id="pem" readonly rows="4" :value="pemOf(selected)" class="mt-1 w-full rounded-md border border-slate-300 bg-slate-50 p-2 font-mono text-xs" />
      </div>
      <p v-if="selected.status === 'revoked'" class="mt-3 rounded bg-red-50 px-3 py-2 text-sm text-danger">Kunci ini telah dicabut oleh pemiliknya. Jangan dipercaya untuk tanda tangan baru.</p>
      <div class="mt-5 flex flex-wrap gap-3">
        <RouterLink :to="{ name: 'verify', query: { keyId: selected.keyId } }" class="rounded-md bg-navy-900 px-4 py-2 text-sm font-medium text-white hover:bg-navy-700">Verifikasi dokumen dengan kunci ini</RouterLink>
        <button class="rounded-md border border-slate-300 px-4 py-2 text-sm hover:bg-slate-50" @click="downloadText(`signify-public-${selected.keyId.slice(0, 8)}.pem`, pemOf(selected), 'application/x-pem-file')">⬇ Unduh PEM</button>
      </div>
    </DetailModal>
  </section>
</template>
