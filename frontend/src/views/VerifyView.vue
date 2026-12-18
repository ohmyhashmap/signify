<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import CryptoInspector from '@/components/CryptoInspector.vue'
import HashDiff from '@/components/HashDiff.vue'
import { useClipboard } from '@/composables/useClipboard'
import { listMyKeys, searchKeys, type PublicKeyRecord } from '@/services/keys'
import { recordVerification } from '@/services/verifications'
import { useAuthStore } from '@/stores/auth'
import { useToastStore } from '@/stores/toast'
import { importPublicKeyFromSpki, keyIdOfPublicKey, formatKeyId, parsePublicKeyFile } from '@/utils/crypto/ecdsa'
import { fromBase64 } from '@/utils/crypto/encoding'
import { hexDiffCount, verifyDocument, type KeyInput, type KeySource, type VerificationReport } from '@/utils/crypto/verification'
import { formatBytes, MAX_DOCUMENT_BYTES, readDocument } from '@/utils/documents'
import { fromVerification } from '@/utils/inspector'

const auth = useAuthStore()
const toast = useToastStore()
const { copy } = useClipboard()
const route = useRoute()

const docFile = ref<File | null>(null)
const sigFile = ref<File | null>(null)
const source = ref<KeySource>('uploaded')
const uploadedKey = ref<{ key: CryptoKey; keyId: string; name: string } | null>(null)
const myKeys = ref<PublicKeyRecord[]>([])
const selectedId = ref('')
const dirQuery = ref('')
const dirResults = ref<PublicKeyRecord[]>([])
const dirSelectedId = ref('')
const dirState = ref<'idle' | 'loading' | 'error'>('idle')
const verifying = ref(false)
const report = ref<VerificationReport | null>(null)
const recordNote = ref('')
const dragging = ref(false)

const msg = (e: unknown) => (e instanceof Error ? e.message : 'Terjadi kesalahan tak terduga')
const keyReady = computed(() =>
  source.value === 'embedded' ||
  (source.value === 'uploaded' && !!uploadedKey.value) ||
  (source.value === 'published' && !!selectedId.value) ||
  (source.value === 'directory' && !!dirSelectedId.value),
)
const canVerify = computed(() => !!docFile.value && !!sigFile.value && keyReady.value && !verifying.value)
const inspectorData = computed(() => (report.value && docFile.value ? fromVerification(report.value, docFile.value.name, docFile.value.size) : null))
const isValid = computed(() => report.value?.result === 'VALID')
const conditional = computed(() => isValid.value && report.value?.identityConfirmed === false)

function clearResult() { report.value = null; recordNote.value = '' }

function setDocument(f: File | undefined | null) {
  clearResult()
  if (!f) return
  if (f.size > MAX_DOCUMENT_BYTES) { toast.error(`Berkas terlalu besar (maks. ${formatBytes(MAX_DOCUMENT_BYTES)}).`); return }
  docFile.value = f
}
const onPickDocument = (ev: Event) => { const i = ev.target as HTMLInputElement; setDocument(i.files?.[0]); i.value = '' }
const onDrop = (ev: DragEvent) => { dragging.value = false; setDocument(ev.dataTransfer?.files?.[0]) }

function onPickSignature(ev: Event) {
  const i = ev.target as HTMLInputElement
  const f = i.files?.[0]
  i.value = ''
  clearResult()
  if (!f) return
  if (f.size > 100_000) { toast.error('Berkas signature terlalu besar; ini bukan berkas signature SIGNIFY.'); return }
  sigFile.value = f
}

async function onPickPublicKey(ev: Event) {
  const i = ev.target as HTMLInputElement
  const f = i.files?.[0]
  i.value = ''
  clearResult()
  if (!f) return
  try {
    if (f.size > 10_000) throw new Error('Berkas terlalu besar untuk sebuah public key')
    const key = await parsePublicKeyFile(await f.text())
    uploadedKey.value = { key, keyId: await keyIdOfPublicKey(key), name: f.name }
  } catch (e) {
    uploadedKey.value = null
    toast.error(msg(e))
  }
}

let dirSeq = 0
async function searchDirectory(preselectKeyId?: string) {
  const mine = ++dirSeq
  dirState.value = 'loading'
  try {
    const r = await searchKeys({ scope: 'all', q: dirQuery.value.trim(), limit: 20 })
    if (mine !== dirSeq) return
    dirResults.value = r.keys
    dirState.value = 'idle'
    const exact = preselectKeyId ? r.keys.find((k) => k.keyId === preselectKeyId) : undefined
    dirSelectedId.value = exact ? exact.id : r.keys.some((k) => k.id === dirSelectedId.value) ? dirSelectedId.value : ''
  } catch {
    if (mine === dirSeq) dirState.value = 'error'
  }
}
let dirTimer: ReturnType<typeof setTimeout> | undefined
watch(dirQuery, () => { clearTimeout(dirTimer); dirTimer = setTimeout(() => void searchDirectory(), 350) })

async function resolveKey(): Promise<KeyInput> {
  if (source.value === 'directory') {
    const rec = dirResults.value.find((k) => k.id === dirSelectedId.value)
    if (!rec) throw new Error('Pilih public key dari direktori terlebih dahulu')
    return {
      source: 'directory', key: await importPublicKeyFromSpki(fromBase64(rec.publicKeySpki)), keyId: rec.keyId, revoked: rec.status === 'revoked',
      note: `Public key ini terdaftar atas nama "${rec.ownerName}" (email ${rec.ownerEmail}, ${rec.emailVerified ? 'terverifikasi' : 'belum terverifikasi'}). Direktori tidak membuktikan identitas dunia nyata; cocokkan Key ID dengan pemilik lewat jalur lain.`,
    }
  }
  if (source.value === 'embedded') return { source: 'embedded' }
  if (source.value === 'uploaded' && uploadedKey.value) {
    const rec = myKeys.value.find((k) => k.keyId === uploadedKey.value?.keyId)
    return { source: 'uploaded', key: uploadedKey.value.key, keyId: uploadedKey.value.keyId, revoked: rec?.status === 'revoked' }
  }
  const rec = myKeys.value.find((k) => k.id === selectedId.value)
  if (!rec) throw new Error('Pilih public key terlebih dahulu')
  return { source: 'published', key: await importPublicKeyFromSpki(fromBase64(rec.publicKeySpki)), keyId: rec.keyId, revoked: rec.status === 'revoked' }
}

async function onVerify() {
  if (!docFile.value || !sigFile.value) return
  verifying.value = true
  clearResult()
  try {
    const [bytes, signatureText, publicKey] = await Promise.all([readDocument(docFile.value), sigFile.value.text(), resolveKey()])
    const r = await verifyDocument({ bytes, filename: docFile.value.name, signatureText, publicKey })
    report.value = r
    if (auth.user) {
      try {
        await recordVerification({
          documentFilename: docFile.value.name, computedHash: r.computedHash, claimedHash: r.claimedHash,
          hashMatch: r.hashMatch, ecdsaValid: r.ecdsaValid, result: r.result, failureReason: r.failureReason, keyId: r.usedKeyId,
        })
        recordNote.value = 'Hasil tercatat di riwayat Anda (laporan dari browser ini; server tidak memiliki dokumen untuk memeriksa ulang).'
      } catch {
        recordNote.value = 'Hasil verifikasi tetap berlaku, tetapi gagal dicatat di riwayat.'
      }
    } else {
      recordNote.value = 'Masuk ke akun jika ingin menyimpan riwayat verifikasi.'
    }
  } catch (e) {
    toast.error(msg(e))
  } finally {
    verifying.value = false
  }
}

function reset() {
  docFile.value = null; sigFile.value = null; uploadedKey.value = null; selectedId.value = ''
  clearResult()
}

onMounted(async () => {
  if (!auth.user) return
  try { myKeys.value = await listMyKeys() } catch { /* opsi kunci terpublikasi dinonaktifkan */ }
  const fromDirectory = typeof route.query.keyId === 'string' ? route.query.keyId : ''
  if (/^[0-9a-f]{64}$/.test(fromDirectory)) {
    source.value = 'directory'
    dirQuery.value = fromDirectory.slice(0, 16)
    clearTimeout(dirTimer)
    await searchDirectory(fromDirectory)
  }
})
onBeforeUnmount(() => { clearTimeout(dirTimer); reset() })
</script>

<template>
  <section class="mx-auto max-w-4xl space-y-6">
    <header>
      <h1 class="text-2xl font-semibold text-navy-900">Verify Document</h1>
      <p class="mt-1 text-slate-600">Verifikasi berjalan sepenuhnya di browser Anda. Dokumen tidak diunggah ke server dan tidak perlu login.</p>
    </header>

    <!-- 1. Dokumen -->
    <div class="rounded-lg border border-slate-200 bg-white p-6 shadow-sm">
      <h2 class="font-semibold text-navy-900">1. Dokumen yang diterima</h2>
      <label class="mt-3 flex cursor-pointer flex-col items-center rounded-lg border-2 border-dashed px-4 py-6 text-center transition"
        :class="dragging ? 'border-accent bg-blue-50' : 'border-slate-300 hover:bg-slate-50'"
        @dragover.prevent="dragging = true" @dragleave="dragging = false" @drop.prevent="onDrop">
        <span class="font-medium">Tarik berkas ke sini atau klik untuk memilih</span>
        <span class="mt-1 text-sm text-slate-500">Format apa pun, maks. 100 MB</span>
        <input type="file" class="sr-only" @change="onPickDocument" />
      </label>
      <p v-if="docFile" class="mt-3 text-sm"><span class="break-all font-medium">{{ docFile.name }}</span> — {{ formatBytes(docFile.size) }}<span v-if="docFile.size === 0" class="text-amber-700"> (berkas kosong)</span></p>
    </div>

    <!-- 2. Signature -->
    <div class="rounded-lg border border-slate-200 bg-white p-6 shadow-sm">
      <h2 class="font-semibold text-navy-900">2. Berkas tanda tangan (.json)</h2>
      <label class="mt-3 inline-block cursor-pointer rounded-md border border-slate-300 px-4 py-2 font-medium hover:bg-slate-50">
        Pilih berkas signature
        <input type="file" accept=".json,application/json,.sig" class="sr-only" @change="onPickSignature" />
      </label>
      <p v-if="sigFile" class="mt-3 break-all text-sm">{{ sigFile.name }}</p>
    </div>

    <!-- 3. Public key -->
    <div class="rounded-lg border border-slate-200 bg-white p-6 shadow-sm">
      <h2 class="font-semibold text-navy-900">3. Public key pengirim</h2>
      <fieldset class="mt-3 space-y-3 text-sm">
        <legend class="sr-only">Sumber public key</legend>

        <label class="flex items-start gap-2"><input v-model="source" type="radio" value="uploaded" class="mt-1" @change="clearResult" />
          <span>
            <span class="font-medium">Unggah berkas public key</span> <span class="text-success">(disarankan)</span>
            <span class="block text-slate-500">SPKI PEM ("BEGIN PUBLIC KEY") atau JWK publik yang Anda terima dari pengirim lewat jalur tepercaya.</span>
          </span>
        </label>
        <div v-if="source === 'uploaded'" class="ml-6">
          <label class="inline-block cursor-pointer rounded-md border border-slate-300 px-3 py-1.5 hover:bg-slate-50">Pilih berkas
            <input type="file" accept=".pem,.json,.jwk,text/plain,application/json" class="sr-only" @change="onPickPublicKey" />
          </label>
          <p v-if="uploadedKey" class="mt-2 break-all font-mono text-xs">{{ uploadedKey.name }} — Key ID {{ formatKeyId(uploadedKey.keyId) }}</p>
        </div>

        <label class="flex items-start gap-2" :class="auth.user && myKeys.length ? '' : 'opacity-50'">
          <input v-model="source" type="radio" value="published" :disabled="!auth.user || !myKeys.length" class="mt-1" @change="clearResult" />
          <span>
            <span class="font-medium">Kunci terpublikasi milik saya</span>
            <span class="block text-slate-500">{{ auth.user ? (myKeys.length ? 'Pilih dari daftar kunci akun Anda.' : 'Belum ada kunci terpublikasi di akun Anda.') : 'Masuk untuk memakai opsi ini. Pemilihan dari direktori semua pengguna tersedia di fase berikutnya.' }}</span>
          </span>
        </label>
        <select v-if="source === 'published'" v-model="selectedId" class="ml-6 rounded-md border border-slate-300 px-3 py-2" @change="clearResult">
          <option value="">— pilih kunci —</option>
          <option v-for="k in myKeys" :key="k.id" :value="k.id">{{ k.label || 'Tanpa label' }} · {{ k.keyId.slice(0, 12) }}… {{ k.status === 'revoked' ? '(dicabut)' : '' }}</option>
        </select>

        <label class="flex items-start gap-2" :class="auth.user ? '' : 'opacity-50'">
          <input v-model="source" type="radio" value="directory" :disabled="!auth.user" class="mt-1" @change="clearResult" />
          <span>
            <span class="font-medium">Pilih dari Public Key Directory</span>
            <span class="block text-slate-500">{{ auth.user ? 'Cari berdasarkan nama pemilik, label, atau awalan Key ID.' : 'Masuk untuk memakai direktori.' }} Direktori tidak membuktikan identitas dunia nyata.</span>
          </span>
        </label>
        <div v-if="source === 'directory'" class="ml-6 space-y-2">
          <input v-model="dirQuery" type="search" maxlength="100" placeholder="Cari…" aria-label="Cari di direktori" class="w-full rounded-md border border-slate-300 px-3 py-2" @focus="!dirResults.length && searchDirectory()" />
          <p v-if="dirState === 'loading'" class="text-slate-500">Mencari…</p>
          <p v-else-if="dirState === 'error'" class="text-danger">Gagal memuat direktori.</p>
          <p v-else-if="!dirResults.length" class="text-slate-500">Ketik untuk mencari, atau klik kolom di atas untuk menampilkan kunci terbaru.</p>
          <select v-else v-model="dirSelectedId" class="w-full rounded-md border border-slate-300 px-3 py-2" @change="clearResult">
            <option value="">— pilih kunci —</option>
            <option v-for="k in dirResults" :key="k.id" :value="k.id">{{ k.ownerName }} · {{ k.label || 'tanpa label' }} · {{ k.keyId.slice(0, 12) }}… {{ k.status === 'revoked' ? '(dicabut)' : '' }}</option>
          </select>
        </div>

        <label class="flex items-start gap-2"><input v-model="source" type="radio" value="embedded" class="mt-1" @change="clearResult" />
          <span>
            <span class="font-medium">Gunakan kunci yang tertanam di berkas signature</span>
            <span class="block text-amber-700">Kurang aman: kunci ini berasal dari berkas yang sama. Hasilnya hanya membuktikan konsistensi matematis, bukan identitas penandatangan.</span>
          </span>
        </label>
      </fieldset>
    </div>

    <div class="flex flex-wrap items-center gap-3">
      <button :disabled="!canVerify" class="rounded-md bg-navy-900 px-5 py-2.5 font-medium text-white hover:bg-navy-700 disabled:cursor-not-allowed disabled:opacity-50" @click="onVerify">
        {{ verifying ? 'Memverifikasi…' : 'Verifikasi' }}
      </button>
      <button v-if="docFile || sigFile || report" class="text-sm text-slate-500 hover:underline" @click="reset">Mulai ulang</button>
      <p v-if="!canVerify && !verifying" class="text-sm text-slate-500">Lengkapi dokumen, berkas signature, dan public key.</p>
    </div>

    <!-- Hasil -->
    <div v-if="report" class="space-y-4" aria-live="polite">
      <div role="status" class="rounded-lg border-2 p-5"
        :class="!isValid ? 'border-danger bg-red-50' : conditional ? 'border-amber-400 bg-amber-50' : 'border-success bg-green-50'">
        <p class="text-lg font-bold" :class="!isValid ? 'text-danger' : conditional ? 'text-amber-800' : 'text-success'">{{ report.headline }}</p>
        <ul class="mt-2 list-disc space-y-1 pl-5 text-sm text-slate-800">
          <li v-for="d in report.details" :key="d">{{ d }}</li>
        </ul>
      </div>

      <div v-for="w in report.warnings" :key="w" class="rounded bg-amber-50 px-4 py-2 text-sm text-amber-900" role="alert">{{ w }}</div>

      <div class="rounded-lg border border-slate-200 bg-white p-6 shadow-sm">
        <h2 class="font-semibold text-navy-900">Perbandingan hash SHA-256</h2>
        <div class="mt-3 space-y-4 text-sm">
          <div>
            <p class="font-medium text-slate-700">Hash pada berkas signature (e)</p>
            <HashDiff v-if="report.claimedHash" :value="report.claimedHash" :other="report.computedHash" />
            <p v-else class="text-slate-500">Tidak tersedia (berkas signature tidak dapat dibaca).</p>
          </div>
          <div>
            <div class="flex items-center justify-between">
              <p class="font-medium text-slate-700">Hash dokumen yang dihitung ulang (e′)</p>
              <button class="text-accent hover:underline" @click="copy(report.computedHash)">Copy</button>
            </div>
            <HashDiff :value="report.computedHash" :other="report.claimedHash" />
          </div>
          <p v-if="report.claimedHash" class="font-medium" :class="report.hashMatch ? 'text-success' : 'text-danger'">
            {{ report.hashMatch ? 'Cocok: kedua hash identik.' : `Berbeda: ${hexDiffCount(report.computedHash, report.claimedHash)} dari 64 digit hex tidak sama (efek avalanche).` }}
          </p>
        </div>

        <dl class="mt-5 grid grid-cols-[11rem_1fr] gap-y-2 border-t border-slate-100 pt-4 text-sm">
          <dt class="text-slate-500">Verifikasi ECDSA</dt>
          <dd :class="report.ecdsaValid === null ? 'text-slate-500' : report.ecdsaValid ? 'text-success' : 'text-danger'">
            {{ report.ecdsaValid === null ? 'Tidak dijalankan' : report.ecdsaValid ? 'Lulus (v = r)' : 'Gagal' }}
          </dd>
          <dt class="text-slate-500">Key ID</dt>
          <dd :class="report.keyIdMatch === null ? 'text-slate-500' : report.keyIdMatch ? 'text-success' : 'text-danger'">
            {{ report.keyIdMatch === null ? '—' : report.keyIdMatch ? 'Sesuai dengan public key' : 'Tidak sesuai' }}
          </dd>
          <dt class="text-slate-500">Key ID yang dipakai</dt><dd class="break-all font-mono text-xs">{{ report.usedKeyId ? formatKeyId(report.usedKeyId) : '—' }}</dd>
          <dt class="text-slate-500">Key ID di signature</dt><dd class="break-all font-mono text-xs">{{ report.claimedKeyId ? formatKeyId(report.claimedKeyId) : '—' }}</dd>
          <template v-if="report.signatureFile">
            <dt class="text-slate-500">Timestamp (klaim)</dt><dd>{{ report.signatureFile.timestamp }}</dd>
          </template>
        </dl>
        <p class="mt-3 rounded bg-slate-50 px-3 py-2 text-xs text-slate-600">
          Timestamp berasal dari penandatangan dan <strong>bukan</strong> bukti waktu tepercaya. VALID berarti dokumen utuh dan
          ditandatangani oleh pemilik private key dari public key ini, bukan jaminan siapa orang di baliknya.
        </p>
        <p v-if="recordNote" class="mt-3 text-xs text-slate-500">{{ recordNote }}</p>
      </div>

      <CryptoInspector v-if="inspectorData" :data="inspectorData" />
    </div>
  </section>
</template>
