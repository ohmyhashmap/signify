<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import CryptoInspector from '@/components/CryptoInspector.vue'
import { ApiError } from '@/services/api'
import { recordSigned } from '@/services/documents'
import { listMyKeys, type PublicKeyRecord } from '@/services/keys'
import { useToastStore } from '@/stores/toast'
import { exportPublicSpki, formatKeyId, keyIdFromSpki, parsePrivateKeyFile } from '@/utils/crypto/ecdsa'
import { signDocument, type SigningResult } from '@/utils/crypto/signing'
import { checkDocumentFile, formatBytes, magicWarning, mimeForName, readDocument } from '@/utils/documents'
import { downloadText } from '@/utils/download'
import { fromSigning } from '@/utils/inspector'

interface LoadedKey { signingKey: CryptoKey; publicKey: CryptoKey; keyId: string }

const toast = useToastStore()

const docFile = ref<File | null>(null)
const docWarning = ref('')
const dragging = ref(false)
const key = ref<LoadedKey | null>(null)
const myKeys = ref<PublicKeyRecord[]>([])
const signing = ref(false)
const result = ref<SigningResult | null>(null)
const record = ref<{ state: 'saved' | 'skipped' | 'failed'; text: string } | null>(null)

// Status kunci terhadap daftar kunci terpublikasi milik pengguna.
const keyStatus = computed<'active' | 'revoked' | 'unpublished' | null>(() => {
  if (!key.value) return null
  const found = myKeys.value.find((k) => k.keyId === key.value?.keyId)
  return found ? found.status : 'unpublished'
})
const inspectorData = computed(() => (result.value && docFile.value ? fromSigning(result.value, docFile.value.name, docFile.value.size) : null))
const canSign = computed(() => !!docFile.value && !!key.value && keyStatus.value !== 'revoked' && !signing.value)
const msg = (e: unknown) => (e instanceof Error ? e.message : 'Terjadi kesalahan tak terduga')

async function setDocument(file: File | undefined | null) {
  result.value = null
  record.value = null
  docWarning.value = ''
  if (!file) return
  try {
    checkDocumentFile(file)
    docFile.value = file
    const head = new Uint8Array(await file.slice(0, 8192).arrayBuffer())
    docWarning.value = magicWarning(file.name, head) ?? ''
  } catch (e) {
    docFile.value = null
    toast.error(msg(e))
  }
}

function onPickDocument(ev: Event) {
  const input = ev.target as HTMLInputElement
  void setDocument(input.files?.[0])
  input.value = ''
}
function onDrop(ev: DragEvent) {
  dragging.value = false
  void setDocument(ev.dataTransfer?.files?.[0])
}

async function onLoadKey(ev: Event) {
  const input = ev.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  result.value = null
  record.value = null
  if (!file) return
  try {
    if (file.size > 10_000) throw new Error('Berkas terlalu besar untuk sebuah private key')
    const loaded = await parsePrivateKeyFile(await file.text())
    key.value = { ...loaded, keyId: await keyIdFromSpki(await exportPublicSpki(loaded.publicKey)) }
  } catch (e) {
    key.value = null
    toast.error(msg(e))
  }
}

async function onSign() {
  if (!docFile.value || !key.value) return
  signing.value = true
  result.value = null
  record.value = null
  try {
    const bytes = await readDocument(docFile.value)
    const res = await signDocument({
      bytes, filename: docFile.value.name, signingKey: key.value.signingKey, publicKey: key.value.publicKey,
    })
    result.value = res

    if (keyStatus.value !== 'active') {
      record.value = { state: 'skipped', text: 'Public key belum dipublikasikan, sehingga riwayat tidak dicatat di server. Signature tetap sah dan dapat diunduh.' }
    } else {
      try {
        await recordSigned({
          filename: docFile.value.name, mimeType: docFile.value.type || mimeForName(docFile.value.name),
          sizeBytes: bytes.length, sha256: res.hashHex, keyId: res.keyId,
          r: res.rHex, s: res.sHex, signedAt: res.file.timestamp,
        })
        record.value = { state: 'saved', text: 'Metadata tercatat di riwayat (tanpa isi dokumen dan tanpa private key).' }
      } catch (e) {
        record.value = { state: 'failed', text: `Gagal mencatat riwayat: ${e instanceof ApiError ? e.message : 'server tidak terjangkau'}. Signature tetap dapat diunduh.` }
      }
    }
    toast.success('Dokumen berhasil ditandatangani')
  } catch (e) {
    toast.error(msg(e))
  } finally {
    signing.value = false
  }
}

function downloadSignature() {
  if (!result.value || !docFile.value) return
  downloadText(`${docFile.value.name}.signature.json`, result.value.json, 'application/json')
}

function reset() {
  docFile.value = null
  docWarning.value = ''
  key.value = null
  result.value = null
  record.value = null
}

onMounted(async () => {
  try { myKeys.value = await listMyKeys() } catch { /* status kunci dianggap tidak diketahui */ }
})
onBeforeUnmount(() => reset()) // lepaskan kunci dari memori saat halaman ditinggalkan
</script>

<template>
  <section class="mx-auto max-w-4xl space-y-6">
    <header>
      <h1 class="text-2xl font-semibold text-navy-900">Sign Document</h1>
      <p class="mt-1 text-slate-600">
        Dokumen dan private key diproses sepenuhnya di browser Anda. Server hanya menerima metadata (nama, ukuran, hash, signature).
      </p>
    </header>

    <!-- Langkah 1: dokumen -->
    <div class="rounded-lg border border-slate-200 bg-white p-6 shadow-sm">
      <h2 class="font-semibold text-navy-900">1. Pilih dokumen</h2>
      <label
        class="mt-3 flex cursor-pointer flex-col items-center justify-center rounded-lg border-2 border-dashed px-4 py-8 text-center transition"
        :class="dragging ? 'border-accent bg-blue-50' : 'border-slate-300 hover:bg-slate-50'"
        @dragover.prevent="dragging = true" @dragleave="dragging = false" @drop.prevent="onDrop"
      >
        <span class="font-medium">Tarik berkas ke sini atau klik untuk memilih</span>
        <span class="mt-1 text-sm text-slate-500">PDF, DOCX, TXT, PNG, JPG/JPEG — maks. 100 MB</span>
        <input type="file" accept=".pdf,.docx,.txt,.png,.jpg,.jpeg" class="sr-only" @change="onPickDocument" />
      </label>
      <dl v-if="docFile" class="mt-4 grid grid-cols-[7rem_1fr] gap-y-1 text-sm">
        <dt class="text-slate-500">Nama</dt><dd class="break-all">{{ docFile.name }}</dd>
        <dt class="text-slate-500">Ukuran</dt><dd>{{ formatBytes(docFile.size) }} ({{ docFile.size.toLocaleString('id-ID') }} byte)</dd>
        <dt class="text-slate-500">Tipe</dt><dd>{{ docFile.type || mimeForName(docFile.name) }}</dd>
      </dl>
      <p v-if="docWarning" role="alert" class="mt-3 rounded bg-amber-50 px-3 py-2 text-sm text-amber-800">{{ docWarning }}</p>
    </div>

    <!-- Langkah 2: private key -->
    <div class="rounded-lg border border-slate-200 bg-white p-6 shadow-sm">
      <h2 class="font-semibold text-navy-900">2. Muat private key</h2>
      <label class="mt-3 inline-block cursor-pointer rounded-md border border-slate-300 px-4 py-2 font-medium hover:bg-slate-50">
        Pilih berkas private key (PEM / JWK)
        <input type="file" accept=".pem,.json,.jwk,text/plain,application/json" class="sr-only" @change="onLoadKey" />
      </label>
      <p class="mt-2 text-xs text-slate-500">Berkas hanya dibaca di browser dan tidak diunggah. Kunci dilepas dari memori saat Anda meninggalkan halaman.</p>
      <div v-if="key" class="mt-4 space-y-2 text-sm">
        <p class="text-slate-500">Key ID</p>
        <p class="break-all font-mono">{{ formatKeyId(key.keyId) }}</p>
        <p v-if="keyStatus === 'active'" class="text-success">Public key terpublikasi dan aktif.</p>
        <p v-else-if="keyStatus === 'unpublished'" class="text-amber-700">Public key ini belum dipublikasikan di akun Anda. Anda tetap dapat menandatangani, tetapi riwayat tidak dicatat.</p>
        <p v-else-if="keyStatus === 'revoked'" role="alert" class="rounded bg-red-50 px-3 py-2 text-danger">Public key ini sudah dicabut. Gunakan kunci lain untuk menandatangani.</p>
      </div>
    </div>

    <!-- Langkah 3: tandatangani -->
    <div class="flex flex-wrap items-center gap-3">
      <button :disabled="!canSign" class="rounded-md bg-navy-900 px-5 py-2.5 font-medium text-white hover:bg-navy-700 disabled:cursor-not-allowed disabled:opacity-50" @click="onSign">
        {{ signing ? 'Memproses…' : '3. Hash & Tandatangani' }}
      </button>
      <button v-if="docFile || key || result" class="text-sm text-slate-500 hover:underline" @click="reset">Mulai ulang</button>
      <p v-if="!docFile || !key" class="text-sm text-slate-500">Pilih dokumen dan private key terlebih dahulu.</p>
    </div>

    <!-- Hasil + Inspector -->
    <div v-if="result" class="space-y-4">
      <div class="space-y-4 rounded-lg border border-green-200 bg-white p-6 shadow-sm">
        <h2 class="font-semibold text-success">Tanda tangan berhasil dibuat</h2>
        <p v-if="record" class="rounded px-3 py-2 text-sm" :class="record.state === 'saved' ? 'bg-green-50 text-success' : 'bg-amber-50 text-amber-800'">{{ record.text }}</p>
        <p class="rounded bg-slate-50 px-3 py-2 text-xs text-slate-600">
          Nama berkas dan timestamp di berkas signature tidak ikut ditandatangani; hanya isi dokumen yang dilindungi.
        </p>
        <button class="rounded-md bg-accent px-4 py-2 font-medium text-white hover:opacity-90" @click="downloadSignature">
          ⬇ Unduh signature JSON
        </button>
      </div>
      <CryptoInspector v-if="inspectorData && docFile" :data="inspectorData" />
    </div>
  </section>
</template>
