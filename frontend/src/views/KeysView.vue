<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { onBeforeRouteLeave } from 'vue-router'
import ConfirmModal from '@/components/ConfirmModal.vue'
import { ApiError } from '@/services/api'
import { reportKeyGenerated } from '@/services/activities'
import { getChallenge, listMyKeys, publishKey, revokeKey, type PublicKeyRecord } from '@/services/keys'
import { useToastStore } from '@/stores/toast'
import {
  CURVE, buildPublishMessage, exportPrivateJwk, exportPrivatePkcs8Pem, exportPublicJwk, exportPublicSpki,
  exportPublicSpkiPem, formatKeyId, generateKeyPair, keyIdFromSpki, parsePrivateKeyFile, sign,
} from '@/utils/crypto/ecdsa'
import { toBase64 } from '@/utils/crypto/encoding'
import { downloadText } from '@/utils/download'

interface ActiveKey {
  source: 'generated' | 'loaded'
  signingKey: CryptoKey
  /** Hanya ada untuk kunci yang baru dibuat (agar bisa diunduh); null untuk kunci yang dimuat dari berkas. */
  exportable: CryptoKey | null
  publicKey: CryptoKey
  keyId: string
  spkiB64: string
  spkiPem: string
  published: boolean
  privateDownloaded: boolean
}

const toast = useToastStore()
const label = ref('')
const generating = ref(false)
const active = ref<ActiveKey | null>(null)
const publishing = ref(false)

const myKeys = ref<PublicKeyRecord[]>([])
const keysState = ref<'loading' | 'ready' | 'error'>('loading')

const downloadFormat = ref<'pem' | 'jwk' | null>(null) // modal peringatan private key
const understood = ref(false)
const revokeTarget = ref<PublicKeyRecord | null>(null)
const revoking = ref(false)

const unsaved = computed(() => active.value?.source === 'generated' && !active.value.privateDownloaded)
const message = (e: unknown) => (e instanceof ApiError || e instanceof Error ? e.message : 'Terjadi kesalahan tak terduga')
const fmtDate = (iso: string) => new Date(iso).toLocaleString('id-ID', { dateStyle: 'medium', timeStyle: 'short' })

async function activate(
  source: ActiveKey['source'], signingKey: CryptoKey, publicKey: CryptoKey, exportable: CryptoKey | null,
) {
  const spki = await exportPublicSpki(publicKey)
  active.value = {
    source, signingKey, publicKey, exportable,
    keyId: await keyIdFromSpki(spki),
    spkiB64: toBase64(spki),
    spkiPem: await exportPublicSpkiPem(publicKey),
    published: false,
    privateDownloaded: source === 'loaded', // berkasnya sudah dimiliki pengguna
  }
}

async function onGenerate() {
  generating.value = true
  try {
    const kp = await generateKeyPair()
    await activate('generated', kp.privateKey, kp.publicKey, kp.privateKey)
    void reportKeyGenerated().catch(() => {}) // hanya event; tanpa material kunci
  } catch (e) {
    toast.error(`Gagal membuat kunci: ${message(e)}`)
  } finally {
    generating.value = false
  }
}

async function onLoadFile(ev: Event) {
  const input = ev.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!file) return
  try {
    if (file.size > 10_000) throw new Error('Berkas terlalu besar untuk sebuah private key')
    const loaded = await parsePrivateKeyFile(await file.text())
    await activate('loaded', loaded.signingKey, loaded.publicKey, null)
    toast.success('Private key dimuat di browser (tidak diunggah ke server)')
  } catch (e) {
    toast.error(message(e))
  }
}

function openPrivateDownload(format: 'pem' | 'jwk') {
  understood.value = false
  downloadFormat.value = format
}

async function confirmPrivateDownload() {
  const k = active.value
  const format = downloadFormat.value
  if (!k?.exportable || !format) return
  try {
    const short = k.keyId.slice(0, 8)
    if (format === 'pem') {
      downloadText(`signify-private-${short}.pem`, await exportPrivatePkcs8Pem(k.exportable), 'application/x-pem-file')
    } else {
      downloadText(`signify-private-${short}.jwk.json`, JSON.stringify(await exportPrivateJwk(k.exportable), null, 2), 'application/json')
    }
    k.privateDownloaded = true
  } catch (e) {
    toast.error(`Gagal mengekspor: ${message(e)}`)
  } finally {
    downloadFormat.value = null
  }
}

async function downloadPublic(format: 'pem' | 'jwk') {
  const k = active.value
  if (!k) return
  const short = k.keyId.slice(0, 8)
  if (format === 'pem') downloadText(`signify-public-${short}.pem`, k.spkiPem, 'application/x-pem-file')
  else downloadText(`signify-public-${short}.jwk.json`, JSON.stringify(await exportPublicJwk(k.publicKey), null, 2), 'application/json')
}

async function copy(text: string) {
  try {
    await navigator.clipboard.writeText(text)
    toast.success('Disalin ke clipboard')
  } catch {
    toast.error('Gagal menyalin; salin manual dari kotak teks')
  }
}

async function onPublish() {
  const k = active.value
  if (!k) return
  publishing.value = true
  try {
    // 1) minta nonce  2) tandatangani di browser  3) kirim public key + signature (bukan private key)
    const { nonce } = await getChallenge()
    const signature = await sign(k.signingKey, buildPublishMessage(nonce, k.keyId))
    await publishKey({ publicKeySpki: k.spkiB64, label: label.value.trim(), nonce, signature: toBase64(signature) })
    k.published = true
    toast.success('Public key berhasil dipublikasikan')
    await loadKeys()
  } catch (e) {
    toast.error(message(e))
  } finally {
    publishing.value = false
  }
}

async function loadKeys() {
  try {
    myKeys.value = await listMyKeys()
    keysState.value = 'ready'
  } catch {
    keysState.value = 'error'
  }
}

async function confirmRevoke() {
  if (!revokeTarget.value) return
  revoking.value = true
  try {
    await revokeKey(revokeTarget.value.id)
    toast.success('Public key dicabut')
    revokeTarget.value = null
    await loadKeys()
  } catch (e) {
    toast.error(message(e))
  } finally {
    revoking.value = false
  }
}

function clearMemory() {
  if (unsaved.value && !window.confirm('Private key belum diunduh dan akan hilang permanen. Lanjutkan?')) return
  active.value = null
}

function beforeUnload(e: BeforeUnloadEvent) {
  if (unsaved.value) e.preventDefault()
}
onMounted(() => {
  void loadKeys()
  window.addEventListener('beforeunload', beforeUnload)
})
onBeforeUnmount(() => {
  window.removeEventListener('beforeunload', beforeUnload)
  active.value = null // kunci tidak dipertahankan di memori setelah halaman ditinggalkan
})
onBeforeRouteLeave(() => {
  if (unsaved.value) return window.confirm('Private key belum diunduh dan akan hilang permanen. Tinggalkan halaman?')
})
</script>

<template>
  <section class="mx-auto max-w-4xl space-y-8">
    <header>
      <h1 class="text-2xl font-semibold text-navy-900">Key Management</h1>
      <p class="mt-1 text-slate-600">Pasangan kunci dibuat dan disimpan di browser Anda. Private key tidak pernah dikirim ke server.</p>
    </header>

    <!-- 1. Buat / muat kunci -->
    <div class="rounded-lg border border-slate-200 bg-white p-6 shadow-sm">
      <h2 class="font-semibold text-navy-900">Buat atau muat kunci</h2>
      <div class="mt-4 grid gap-4 sm:grid-cols-2">
        <div>
          <label for="curve" class="block text-sm font-medium text-slate-700">Algoritma / kurva</label>
          <select id="curve" disabled class="mt-1 w-full rounded-md border border-slate-300 bg-slate-100 px-3 py-2">
            <option>ECDSA — NIST P-256 (secp256r1)</option>
          </select>
          <p class="mt-1 text-xs text-slate-500">secp256k1 tidak didukung Web Crypto API.</p>
        </div>
        <div>
          <label for="label" class="block text-sm font-medium text-slate-700">Label (opsional)</label>
          <input id="label" v-model="label" maxlength="80" placeholder="mis. Laptop kerja" class="mt-1 w-full rounded-md border border-slate-300 px-3 py-2 outline-none focus:ring-2 focus:ring-accent" />
        </div>
      </div>
      <div class="mt-4 flex flex-wrap gap-3">
        <button :disabled="generating" class="rounded-md bg-navy-900 px-4 py-2 font-medium text-white hover:bg-navy-700 disabled:opacity-60" @click="onGenerate">
          {{ generating ? 'Membuat…' : 'Generate Key Pair' }}
        </button>
        <label class="cursor-pointer rounded-md border border-slate-300 px-4 py-2 font-medium hover:bg-slate-50">
          Muat private key dari berkas
          <input type="file" accept=".pem,.json,.jwk,text/plain,application/json" class="sr-only" @change="onLoadFile" />
        </label>
      </div>
      <p class="mt-2 text-xs text-slate-500">Format yang diterima: PKCS#8 PEM ("BEGIN PRIVATE KEY") atau JWK. Berkas dibaca lokal.</p>
    </div>

    <!-- 2. Kunci aktif -->
    <div v-if="active" class="space-y-4 rounded-lg border border-slate-200 bg-white p-6 shadow-sm">
      <div class="flex items-start justify-between gap-4">
        <h2 class="font-semibold text-navy-900">
          {{ active.source === 'generated' ? 'Kunci baru siap' : 'Kunci dimuat' }}
        </h2>
        <button class="text-sm text-slate-500 hover:text-danger" @click="clearMemory">Hapus dari memori</button>
      </div>

      <p v-if="unsaved" role="alert" class="rounded bg-amber-50 px-3 py-2 text-sm text-amber-800">
        Private key hanya ada di memori halaman ini. Unduh dan simpan di tempat aman sebelum meninggalkan halaman; jika hilang, tidak ada cara memulihkannya.
      </p>

      <div>
        <p class="text-sm text-slate-500">Key ID (SHA-256 dari public key)</p>
        <p class="mt-1 break-all font-mono text-sm">{{ formatKeyId(active.keyId) }}</p>
      </div>

      <dl class="grid grid-cols-[9rem_1fr] gap-y-1 text-sm">
        <dt class="text-slate-500">Algoritma</dt><dd>ECDSA</dd>
        <dt class="text-slate-500">Kurva</dt><dd>NIST {{ CURVE }} (secp256r1), 256-bit</dd>
        <dt class="text-slate-500">Hash</dt><dd>SHA-256</dd>
        <dt class="text-slate-500">Format signature</dt><dd>IEEE P1363 (r‖s, 64 byte)</dd>
      </dl>

      <div>
        <div class="flex items-center justify-between">
          <label for="pubkey" class="text-sm font-medium text-slate-700">Public key (SPKI PEM)</label>
          <button class="text-sm text-accent hover:underline" @click="copy(active.spkiPem)">Copy</button>
        </div>
        <textarea id="pubkey" readonly rows="4" :value="active.spkiPem" class="mt-1 w-full rounded-md border border-slate-300 bg-slate-50 p-2 font-mono text-xs" />
      </div>

      <div class="flex flex-wrap gap-3">
        <template v-if="active.exportable">
          <button class="rounded-md bg-danger px-4 py-2 text-sm font-medium text-white hover:opacity-90" @click="openPrivateDownload('pem')">⬇ Private key (PEM)</button>
          <button class="rounded-md bg-danger px-4 py-2 text-sm font-medium text-white hover:opacity-90" @click="openPrivateDownload('jwk')">⬇ Private key (JWK)</button>
        </template>
        <button class="rounded-md border border-slate-300 px-4 py-2 text-sm hover:bg-slate-50" @click="downloadPublic('pem')">⬇ Public key (PEM)</button>
        <button class="rounded-md border border-slate-300 px-4 py-2 text-sm hover:bg-slate-50" @click="downloadPublic('jwk')">⬇ Public key (JWK)</button>
      </div>

      <div class="border-t border-slate-200 pt-4">
        <p class="text-sm text-slate-600">
          Publikasi mengirim <strong>hanya public key</strong> dan bukti bahwa Anda memegang private key-nya (tanda tangan atas nonce dari server).
        </p>
        <button :disabled="publishing || active.published" class="mt-3 rounded-md bg-accent px-4 py-2 font-medium text-white hover:opacity-90 disabled:opacity-60" @click="onPublish">
          {{ active.published ? 'Sudah dipublikasikan' : publishing ? 'Memproses…' : 'Publikasikan public key' }}
        </button>
      </div>
    </div>

    <!-- 3. Daftar kunci terpublikasi -->
    <div class="rounded-lg border border-slate-200 bg-white p-6 shadow-sm">
      <h2 class="font-semibold text-navy-900">Public key Anda yang terpublikasi</h2>
      <p v-if="keysState === 'loading'" class="mt-4 text-slate-500">Memuat…</p>
      <div v-else-if="keysState === 'error'" class="mt-4 space-y-2">
        <p class="text-danger">Gagal memuat daftar kunci.</p>
        <button class="rounded bg-accent px-3 py-1.5 text-sm text-white" @click="loadKeys">Coba lagi</button>
      </div>
      <p v-else-if="myKeys.length === 0" class="mt-4 text-slate-500">Belum ada public key yang dipublikasikan. Buat kunci di atas lalu publikasikan.</p>
      <div v-else class="mt-4 overflow-x-auto">
        <table class="w-full min-w-[36rem] text-left text-sm">
          <thead class="text-slate-500">
            <tr><th class="py-2 pr-4 font-medium">Label</th><th class="pr-4 font-medium">Key ID</th><th class="pr-4 font-medium">Dipublikasikan</th><th class="pr-4 font-medium">Status</th><th /></tr>
          </thead>
          <tbody>
            <tr v-for="k in myKeys" :key="k.id" class="border-t border-slate-100">
              <td class="py-2 pr-4">{{ k.label || '—' }}</td>
              <td class="pr-4 font-mono text-xs" :title="k.keyId">{{ k.keyId.slice(0, 16) }}…</td>
              <td class="pr-4">{{ fmtDate(k.publishedAt) }}</td>
              <td class="pr-4">
                <span class="rounded px-2 py-0.5 text-xs" :class="k.status === 'active' ? 'bg-green-100 text-success' : 'bg-red-100 text-danger'">
                  {{ k.status === 'active' ? 'Aktif' : 'Dicabut' }}
                </span>
              </td>
              <td class="text-right">
                <button v-if="k.status === 'active'" class="text-danger hover:underline" @click="revokeTarget = k">Cabut</button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- Modal: peringatan unduh private key -->
    <ConfirmModal
      v-if="downloadFormat"
      title="Unduh private key"
      confirm-text="Unduh private key"
      danger
      :confirm-disabled="!understood"
      @confirm="confirmPrivateDownload"
      @cancel="downloadFormat = null"
    >
      <ul class="list-disc space-y-1 pl-5">
        <li>Siapa pun yang memegang berkas ini dapat menandatangani atas nama Anda.</li>
        <li>Berkas <strong>tidak dienkripsi</strong>. Simpan di tempat aman, jangan dikirim lewat email/chat atau diunggah ke repositori.</li>
        <li>SIGNIFY tidak menyimpan salinannya dan tidak dapat memulihkannya.</li>
      </ul>
      <label class="mt-4 flex items-start gap-2">
        <input v-model="understood" type="checkbox" class="mt-1" />
        <span>Saya memahami risikonya dan akan menyimpan berkas ini dengan aman.</span>
      </label>
    </ConfirmModal>

    <!-- Modal: cabut kunci -->
    <ConfirmModal
      v-if="revokeTarget"
      title="Cabut public key?"
      confirm-text="Cabut"
      danger
      :busy="revoking"
      @confirm="confirmRevoke"
      @cancel="revokeTarget = null"
    >
      Kunci <span class="font-mono">{{ revokeTarget.keyId.slice(0, 16) }}…</span> akan ditandai <strong>dicabut</strong> dan tidak dapat diaktifkan kembali.
      Tanda tangan yang sudah dibuat tetap valid secara matematis, tetapi verifikasi akan menampilkan peringatan.
    </ConfirmModal>
  </section>
</template>
