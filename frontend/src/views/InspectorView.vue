<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import CryptoInspector from '@/components/CryptoInspector.vue'
import HashDiff from '@/components/HashDiff.vue'
import { useToastStore } from '@/stores/toast'
import { keyIdOfPublicKey, parsePublicKeyFile, sha256 } from '@/utils/crypto/ecdsa'
import { toHex, utf8 } from '@/utils/crypto/encoding'
import { parseSignatureFile } from '@/utils/crypto/signatureFile'
import { hexDiffCount, verifyDocument } from '@/utils/crypto/verification'
import { formatBytes, MAX_DOCUMENT_BYTES, readDocument } from '@/utils/documents'
import { fromSignatureFile, fromVerification, type InspectorData } from '@/utils/inspector'

const toast = useToastStore()
const sigFile = ref<File | null>(null)
const docFile = ref<File | null>(null)
const keyFile = ref<{ key: CryptoKey; keyId: string; name: string } | null>(null)
const data = ref<InspectorData | null>(null)
const error = ref('')
const busy = ref(false)

const msg = (e: unknown) => (e instanceof Error ? e.message : 'Terjadi kesalahan tak terduga')
const pick = (ev: Event, fn: (f: File) => void) => {
  const i = ev.target as HTMLInputElement
  const f = i.files?.[0]
  i.value = ''
  data.value = null
  error.value = ''
  if (f) fn(f)
}
const onSig = (ev: Event) => pick(ev, (f) => { if (f.size > 100_000) toast.error('Berkas terlalu besar untuk berkas signature'); else sigFile.value = f })
const onDoc = (ev: Event) => pick(ev, (f) => { if (f.size > MAX_DOCUMENT_BYTES) toast.error('Berkas terlalu besar'); else docFile.value = f })
async function onKey(ev: Event) {
  const i = ev.target as HTMLInputElement
  const f = i.files?.[0]
  i.value = ''
  data.value = null
  if (!f) return
  try {
    const key = await parsePublicKeyFile(await f.text())
    keyFile.value = { key, keyId: await keyIdOfPublicKey(key), name: f.name }
  } catch (e) {
    keyFile.value = null
    toast.error(msg(e))
  }
}

async function inspect() {
  if (!sigFile.value) return
  busy.value = true
  data.value = null
  error.value = ''
  try {
    const text = await sigFile.value.text()
    const parsed = parseSignatureFile(text) // melempar pesan spesifik bila rusak
    if (docFile.value && keyFile.value) {
      const bytes = await readDocument(docFile.value)
      const report = await verifyDocument({
        bytes, filename: docFile.value.name, signatureText: text,
        publicKey: { source: 'uploaded', key: keyFile.value.key, keyId: keyFile.value.keyId },
      })
      data.value = fromVerification(report, docFile.value.name, docFile.value.size)
    } else if (docFile.value) {
      const bytes = await readDocument(docFile.value)
      data.value = fromSignatureFile(parsed, { documentName: docFile.value.name, documentSize: docFile.value.size, computedHash: toHex(await sha256(bytes)) })
    } else {
      data.value = fromSignatureFile(parsed)
    }
  } catch (e) {
    error.value = msg(e)
  } finally {
    busy.value = false
  }
}

// Permainan hash: efek avalanche secara langsung.
const textA = ref('Perjanjian kerja sama No. 001')
const textB = ref('Perjanjian kerja sama No. 002')
const hashA = ref('')
const hashB = ref('')
watch([textA, textB], async () => {
  hashA.value = toHex(await sha256(utf8(textA.value)))
  hashB.value = toHex(await sha256(utf8(textB.value)))
}, { immediate: true })
const playDiff = computed(() => (hashA.value && hashB.value ? hexDiffCount(hashA.value, hashB.value) : 0))
</script>

<template>
  <section class="mx-auto max-w-4xl space-y-8">
    <header>
      <h1 class="text-2xl font-semibold text-navy-900">Cryptography Inspector</h1>
      <p class="mt-1 text-slate-600">Lihat dan pahami nilai-nilai di balik tanda tangan digital. Semua diproses di browser; tidak perlu login.</p>
    </header>

    <div class="rounded-lg border border-slate-200 bg-white p-6 shadow-sm">
      <h2 class="font-semibold text-navy-900">Inspeksi berkas tanda tangan</h2>
      <div class="mt-4 grid gap-4 sm:grid-cols-3">
        <label class="cursor-pointer rounded-md border border-slate-300 p-3 text-sm hover:bg-slate-50">
          <span class="font-medium">Signature (.json)</span> <span class="text-danger">*wajib</span>
          <span class="mt-1 block break-all text-slate-500">{{ sigFile?.name ?? 'belum dipilih' }}</span>
          <input type="file" accept=".json,application/json,.sig" class="sr-only" @change="onSig" />
        </label>
        <label class="cursor-pointer rounded-md border border-slate-300 p-3 text-sm hover:bg-slate-50">
          <span class="font-medium">Dokumen</span> <span class="text-slate-500">(opsional)</span>
          <span class="mt-1 block break-all text-slate-500">{{ docFile ? `${docFile.name} · ${formatBytes(docFile.size)}` : 'untuk menghitung ulang hash' }}</span>
          <input type="file" class="sr-only" @change="onDoc" />
        </label>
        <label class="cursor-pointer rounded-md border border-slate-300 p-3 text-sm hover:bg-slate-50">
          <span class="font-medium">Public key</span> <span class="text-slate-500">(opsional)</span>
          <span class="mt-1 block break-all text-slate-500">{{ keyFile?.name ?? 'untuk verifikasi ECDSA' }}</span>
          <input type="file" accept=".pem,.json,.jwk,text/plain,application/json" class="sr-only" @change="onKey" />
        </label>
      </div>
      <p class="mt-3 text-xs text-slate-500">Dokumen + public key sekaligus akan menjalankan verifikasi ECDSA penuh. Tanpa public key, hanya hash yang dibandingkan.</p>
      <button :disabled="!sigFile || busy" class="mt-4 rounded-md bg-navy-900 px-5 py-2.5 font-medium text-white hover:bg-navy-700 disabled:cursor-not-allowed disabled:opacity-50" @click="inspect">
        {{ busy ? 'Memproses…' : 'Inspeksi' }}
      </button>
      <p v-if="error" role="alert" class="mt-3 rounded bg-red-50 px-3 py-2 text-sm text-danger">{{ error }}</p>
    </div>

    <CryptoInspector v-if="data" :data="data" />

    <!-- Alur ECDSA -->
    <div class="rounded-lg border border-slate-200 bg-white p-6 shadow-sm">
      <h2 class="font-semibold text-navy-900">Alur ECDSA (P-256)</h2>
      <p class="mt-1 text-sm text-slate-600">G = titik dasar kurva, n = orde G, d = private key, Q = d·G = public key.</p>
      <div class="mt-4 grid gap-6 text-sm sm:grid-cols-2">
        <div>
          <h3 class="font-semibold text-slate-800">Signing (pengirim)</h3>
          <ol class="mt-2 list-decimal space-y-1 pl-5 text-slate-700">
            <li>Hitung e = SHA-256(dokumen).</li>
            <li>Pilih nonce acak k (1 ≤ k &lt; n) dari CSPRNG.</li>
            <li>Hitung R = k·G, lalu r = x(R) mod n.</li>
            <li>Hitung s = k<sup>−1</sup>(e + r·d) mod n.</li>
            <li>Keluarkan pasangan (r, s).</li>
          </ol>
        </div>
        <div>
          <h3 class="font-semibold text-slate-800">Verification (penerima)</h3>
          <ol class="mt-2 list-decimal space-y-1 pl-5 text-slate-700">
            <li>Hitung ulang e′ dari dokumen yang diterima.</li>
            <li>Hitung w = s<sup>−1</sup> mod n.</li>
            <li>Hitung u<sub>1</sub> = e′·w dan u<sub>2</sub> = r·w (mod n).</li>
            <li>Hitung titik P = u<sub>1</sub>·G + u<sub>2</sub>·Q, lalu v = x(P) mod n.</li>
            <li>Valid jika dan hanya jika v = r.</li>
          </ol>
        </div>
      </div>
      <p class="mt-4 rounded bg-slate-50 px-3 py-2 text-xs text-slate-600">
        ECDSA tidak mendekripsi tanda tangan untuk memunculkan kembali hash. Penerima hanya memeriksa kesamaan koordinat v = r.
        Pada SIGNIFY, langkah-langkah ini dijalankan oleh Web Crypto API di browser; kita tidak mengimplementasikan algoritmanya sendiri.
      </p>
    </div>

    <!-- Permainan hash -->
    <div class="rounded-lg border border-slate-200 bg-white p-6 shadow-sm">
      <h2 class="font-semibold text-navy-900">Coba efek avalanche</h2>
      <p class="mt-1 text-sm text-slate-600">Ubah satu karakter pada teks kedua dan lihat hash SHA-256 berubah drastis.</p>
      <div class="mt-4 grid gap-4 sm:grid-cols-2">
        <div>
          <label for="ta" class="text-sm font-medium text-slate-700">Teks A</label>
          <textarea id="ta" v-model="textA" rows="3" class="mt-1 w-full rounded-md border border-slate-300 p-2 text-sm" />
          <HashDiff :value="hashA" :other="hashB" />
        </div>
        <div>
          <label for="tb" class="text-sm font-medium text-slate-700">Teks B</label>
          <textarea id="tb" v-model="textB" rows="3" class="mt-1 w-full rounded-md border border-slate-300 p-2 text-sm" />
          <HashDiff :value="hashB" :other="hashA" />
        </div>
      </div>
      <p class="mt-3 text-sm font-medium" :class="playDiff ? 'text-danger' : 'text-success'">
        {{ playDiff ? `${playDiff} dari 64 digit hex berbeda` : 'Kedua hash identik' }}
      </p>
    </div>
  </section>
</template>
