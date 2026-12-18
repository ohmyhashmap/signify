<script setup lang="ts">
import { computed } from 'vue'
import HashDiff from '@/components/HashDiff.vue'
import { useClipboard } from '@/composables/useClipboard'
import { formatKeyId } from '@/utils/crypto/ecdsa'
import { hexDiffCount } from '@/utils/crypto/verification'
import { formatBytes } from '@/utils/documents'
import type { InspectorData } from '@/utils/inspector'

const props = defineProps<{ data: InspectorData }>()
const { copy } = useClipboard()

const hashesDiffer = computed(() => !!props.data.hashHex && !!props.data.claimedHashHex && props.data.hashHex !== props.data.claimedHashHex)
const statusClass = computed(() => ({
  VALID: 'border-success bg-green-50 text-success',
  INVALID: 'border-danger bg-red-50 text-danger',
  SIGNED: 'border-success bg-green-50 text-success',
  NOT_VERIFIED: 'border-slate-300 bg-slate-50 text-slate-700',
})[props.data.status])
const statusLabel = computed(() => ({
  VALID: 'VALID', INVALID: 'TIDAK VALID', SIGNED: 'DITANDATANGANI', NOT_VERIFIED: 'BELUM DIVERIFIKASI',
})[props.data.status])
</script>

<template>
  <section class="space-y-4 rounded-lg border border-slate-200 bg-white p-6 shadow-sm" aria-label="Cryptography Inspector">
    <header>
      <h2 class="text-lg font-semibold text-navy-900">Cryptography Inspector</h2>
      <p class="text-sm text-slate-500">Nilai-nilai kriptografi yang membentuk tanda tangan ini. Buka "Apa ini?" pada tiap bagian untuk penjelasannya.</p>
    </header>

    <!-- 12. Status -->
    <div class="rounded-md border-2 p-4" :class="statusClass" role="status">
      <p class="text-sm font-semibold">Status verifikasi: {{ statusLabel }}</p>
      <p class="mt-1 text-sm">{{ data.statusText }}</p>
    </div>

    <!-- 1-2. Dokumen -->
    <div v-if="data.documentName" class="rounded-md border border-slate-200 p-4">
      <p class="text-sm font-medium text-slate-700">Dokumen</p>
      <p class="mt-1 break-all text-sm">{{ data.documentName }}<span v-if="data.documentSize !== null" class="text-slate-500"> — {{ formatBytes(data.documentSize) }} ({{ data.documentSize.toLocaleString('id-ID') }} byte)</span></p>
    </div>

    <!-- 3-5. Hash -->
    <div v-if="data.hashHex" class="rounded-md border border-slate-200 p-4">
      <div class="flex items-center justify-between">
        <p class="text-sm font-medium text-slate-700">
          Message digest SHA-256 (e{{ data.hashSource === 'computed' ? '′' : '' }})
          <span class="ml-1 rounded bg-slate-100 px-1.5 py-0.5 text-xs font-normal text-slate-600">{{ data.hashSource === 'computed' ? 'dihitung ulang di browser' : 'klaim dari berkas signature' }}</span>
        </p>
        <button class="text-sm text-accent hover:underline" @click="copy(data.hashHex)">Copy</button>
      </div>
      <p class="mt-2 text-xs text-slate-500">Heksadesimal (256 bit = 64 digit)</p>
      <HashDiff :value="data.hashHex" :other="data.claimedHashHex" />
      <template v-if="data.claimedHashHex && hashesDiffer">
        <p class="mt-2 text-xs text-slate-500">Hash pada berkas signature (e)</p>
        <HashDiff :value="data.claimedHashHex" :other="data.hashHex" />
        <p class="mt-1 text-sm font-medium text-danger">{{ hexDiffCount(data.hashHex, data.claimedHashHex) }} dari 64 digit hex berbeda (efek avalanche).</p>
      </template>
      <p v-else-if="data.claimedHashHex && data.hashSource === 'computed'" class="mt-1 text-sm font-medium text-success">Identik dengan hash pada berkas signature.</p>
      <p class="mt-2 text-xs text-slate-500">Base64</p>
      <p class="break-all font-mono text-xs">{{ data.hashBase64 }}</p>
      <details class="mt-3 text-sm text-slate-600">
        <summary class="cursor-pointer text-accent">Apa ini?</summary>
        <p class="mt-1">Sidik jari 256-bit dari isi dokumen. Dokumen yang sama selalu menghasilkan hash yang sama; mengubah satu karakter saja menghasilkan hash yang sama sekali berbeda (efek avalanche). Penerima menghitung ulang hash ini (e′) lalu membandingkannya.</p>
      </details>
    </div>

    <!-- 6-7. r, s -->
    <div v-if="data.rHex && data.sHex" class="rounded-md border border-slate-200 p-4">
      <p class="text-sm font-medium text-slate-700">Tanda tangan (r, s)</p>
      <div class="mt-2 space-y-2">
        <div>
          <div class="flex items-center justify-between"><p class="text-xs text-slate-500">r (32 byte)</p><button class="text-sm text-accent hover:underline" @click="copy(data.rHex)">Copy</button></div>
          <p class="break-all font-mono text-xs">{{ data.rHex }}</p>
        </div>
        <div>
          <div class="flex items-center justify-between"><p class="text-xs text-slate-500">s (32 byte)</p><button class="text-sm text-accent hover:underline" @click="copy(data.sHex)">Copy</button></div>
          <p class="break-all font-mono text-xs">{{ data.sHex }}</p>
        </div>
      </div>
      <details class="mt-3 text-sm text-slate-600">
        <summary class="cursor-pointer text-accent">Apa ini?</summary>
        <p class="mt-1">Hasil ECDSA Signing berupa sepasang bilangan (r, s). Ini <strong>bukan</strong> hash yang dienkripsi dan tidak bisa "didekripsi" untuk memunculkan hash. Penerima memasukkan e′, (r, s), dan public key Q ke ECDSA Verification, lalu memeriksa apakah v = r.</p>
      </details>
    </div>

    <!-- 8. Q -->
    <div v-if="data.qX && data.qY" class="rounded-md border border-slate-200 p-4">
      <p class="text-sm font-medium text-slate-700">Public key Q</p>
      <div v-if="data.qPointHex" class="mt-2">
        <div class="flex items-center justify-between"><p class="text-xs text-slate-500">Titik tidak terkompresi: 04 ‖ x ‖ y (65 byte)</p><button class="text-sm text-accent hover:underline" @click="copy(data.qPointHex)">Copy</button></div>
        <p class="break-all font-mono text-xs">{{ data.qPointHex }}</p>
      </div>
      <p class="mt-2 break-all font-mono text-xs text-slate-600">x: {{ data.qX }}</p>
      <p class="break-all font-mono text-xs text-slate-600">y: {{ data.qY }}</p>
      <p v-if="data.keyId" class="mt-2 text-xs text-slate-500">Key ID (SHA-256 dari SPKI): <span class="break-all font-mono">{{ formatKeyId(data.keyId) }}</span></p>
      <details class="mt-3 text-sm text-slate-600">
        <summary class="cursor-pointer text-accent">Apa ini?</summary>
        <p class="mt-1">Q = d·G adalah titik pada kurva elips yang diturunkan dari private key d. Q boleh dipublikasikan; menghitung d dari Q dianggap tidak layak secara komputasi. Q yang tertulis di berkas signature hanya klaim penandatangan: kepercayaan harus berasal dari public key yang Anda pilih sendiri.</p>
      </details>
    </div>

    <!-- 9-11. Parameter + timestamp -->
    <div class="rounded-md border border-slate-200 p-4">
      <p class="text-sm font-medium text-slate-700">Parameter</p>
      <dl class="mt-2 grid grid-cols-[10rem_1fr] gap-y-1 text-sm">
        <dt class="text-slate-500">Kurva</dt><dd>{{ data.curve }}</dd>
        <dt class="text-slate-500">Algoritma tanda tangan</dt><dd>{{ data.algorithm }}</dd>
        <dt class="text-slate-500">Fungsi hash</dt><dd>{{ data.hashAlgorithm }}</dd>
        <dt class="text-slate-500">Format signature</dt><dd>{{ data.signatureFormat }}</dd>
        <template v-if="data.timestamp"><dt class="text-slate-500">Timestamp</dt><dd>{{ data.timestamp }}</dd></template>
      </dl>
      <p v-if="data.timestamp" class="mt-2 rounded bg-amber-50 px-3 py-2 text-xs text-amber-900">
        Timestamp adalah klaim penandatangan dan <strong>bukan</strong> bukti waktu tepercaya; siapa pun dapat menuliskan waktu apa saja.
      </p>
    </div>

    <!-- Yang tidak pernah ditampilkan -->
    <div class="rounded-md border border-dashed border-slate-300 bg-slate-50 p-4 text-sm text-slate-600">
      <p class="font-medium text-slate-700">Yang sengaja tidak ditampilkan</p>
      <ul class="mt-1 list-disc space-y-1 pl-5">
        <li><strong>Private key (d)</strong>: hanya ada di perangkat pengguna dan tidak pernah dikirim, dicatat, atau ditampilkan di sini.</li>
        <li><strong>Nonce k</strong>: bilangan acak sementara untuk setiap tanda tangan, dibangkitkan oleh Web Crypto dan tidak pernah keluar dari dalamnya. Jika k bocor atau berulang, private key dapat dihitung.</li>
      </ul>
    </div>
  </section>
</template>
