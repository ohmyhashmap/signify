import { exportPublicSpki, importPublicKeyFromJwk, keyIdFromSpki, sha256, verify } from './ecdsa'
import { KeyFormatError, toHex } from './encoding'
import { parseSignatureFile, rsToSignature, SignatureFileError, type SignatureFile } from './signatureFile'

/** Selaras dengan CHECK constraint verification_reason_chk di database. */
export type FailureReason =
  | 'HASH_MISMATCH'
  | 'SIGNATURE_INVALID'
  | 'KEY_MISMATCH'
  | 'MALFORMED_SIGNATURE'
  | 'INVALID_PUBLIC_KEY'
  | 'UNSUPPORTED_FORMAT'

export type KeySource = 'uploaded' | 'published' | 'directory' | 'embedded'

export type KeyInput =
  | { source: 'uploaded' | 'published' | 'directory'; key: CryptoKey; keyId: string; revoked?: boolean; note?: string }
  | { source: 'embedded' } // memakai signerPublicKey di dalam berkas signature (tidak membuktikan identitas)

export interface VerificationReport {
  result: 'VALID' | 'INVALID'
  failureReason: FailureReason | null
  headline: string
  /** Penyebab spesifik, satu per temuan. */
  details: string[]
  warnings: string[]
  computedHash: string
  claimedHash: string | null
  hashMatch: boolean | null
  ecdsaValid: boolean | null
  keyIdMatch: boolean | null
  usedKeyId: string | null
  claimedKeyId: string | null
  keySource: KeySource
  /** false bila public key berasal dari berkas signature itu sendiri. */
  identityConfirmed: boolean
  signatureFile: SignatureFile | null
}

export const hexDiffCount = (a: string, b: string): number => {
  let n = Math.abs(a.length - b.length)
  for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) n++
  return n
}

const HEADLINES: Record<FailureReason, string> = {
  HASH_MISMATCH: 'TIDAK VALID: Dokumen telah dimodifikasi atau signature bukan untuk dokumen ini',
  SIGNATURE_INVALID: 'TIDAK VALID: Tanda tangan palsu atau rusak',
  KEY_MISMATCH: 'TIDAK VALID: Public key tidak cocok dengan penandatangan',
  MALFORMED_SIGNATURE: 'TIDAK VALID: Berkas signature rusak atau tidak sesuai format',
  INVALID_PUBLIC_KEY: 'TIDAK VALID: Public key tidak valid',
  UNSUPPORTED_FORMAT: 'TIDAK VALID: Format atau algoritma signature tidak didukung',
}

/**
 * Verifikasi dokumen. Urutan sesuai tugas: hitung ulang hash (e'), bandingkan dengan hash pada signature,
 * LALU tetap jalankan ECDSA Verification (r, s, Q) terhadap byte dokumen. Kesamaan hash saja tidak pernah
 * cukup untuk menyatakan VALID; VALID mensyaratkan hash cocok, ECDSA lolos, dan Key ID sesuai.
 */
export async function verifyDocument(input: {
  bytes: Uint8Array<ArrayBuffer>
  filename: string
  signatureText: string
  publicKey: KeyInput
}): Promise<VerificationReport> {
  const computedHash = toHex(await sha256(input.bytes))
  const keySource: KeySource = input.publicKey.source
  const base = {
    computedHash, claimedHash: null as string | null, hashMatch: null as boolean | null,
    ecdsaValid: null as boolean | null, keyIdMatch: null as boolean | null,
    usedKeyId: null as string | null, claimedKeyId: null as string | null,
    keySource, identityConfirmed: keySource !== 'embedded', signatureFile: null as SignatureFile | null,
    warnings: [] as string[],
  }
  if (input.bytes.length === 0) base.warnings.push('Dokumen yang diperiksa kosong (0 byte).')

  const fail = (reason: FailureReason, details: string[], extra: Partial<typeof base> = {}): VerificationReport => ({
    ...base, ...extra, result: 'INVALID', failureReason: reason, headline: HEADLINES[reason], details,
  })

  // 1) Validasi struktur berkas signature.
  let sig: SignatureFile
  try {
    sig = parseSignatureFile(input.signatureText)
  } catch (e) {
    const code = e instanceof SignatureFileError ? e.code : 'INVALID_STRUCTURE'
    const reason: FailureReason = code === 'UNSUPPORTED_VERSION' || code === 'UNSUPPORTED_ALGORITHM' ? 'UNSUPPORTED_FORMAT' : 'MALFORMED_SIGNATURE'
    return fail(reason, [e instanceof Error ? e.message : 'Berkas signature tidak valid'])
  }
  base.signatureFile = sig
  base.claimedHash = sig.documentHash
  base.claimedKeyId = sig.keyId

  // 2) Tentukan public key yang dipakai.
  let key: CryptoKey
  let usedKeyId: string
  if (input.publicKey.source === 'embedded') {
    try {
      key = await importPublicKeyFromJwk(sig.signerPublicKey)
    } catch (e) {
      return fail('INVALID_PUBLIC_KEY', [e instanceof KeyFormatError ? e.message : 'Public key pada berkas signature tidak valid'])
    }
    usedKeyId = await keyIdFromSpki(await exportPublicSpki(key))
    base.warnings.push(
      'Public key diambil dari berkas signature itu sendiri. Hasil ini hanya menunjukkan konsistensi matematis; ' +
        'siapa pun dapat membuat dokumen, signature, dan kunci sendiri yang saling cocok. Identitas penandatangan belum dipastikan.',
    )
  } else {
    key = input.publicKey.key
    usedKeyId = input.publicKey.keyId
    if (input.publicKey.note) base.warnings.push(input.publicKey.note)
    if (input.publicKey.revoked) base.warnings.push('Public key ini berstatus DICABUT oleh pemiliknya. Tanda tangan perlu dicurigai meski valid secara matematis.')
  }
  base.usedKeyId = usedKeyId

  // 3) Bandingkan hash, 4) cek Key ID, 5) ECDSA Verification (selalu dijalankan).
  const hashMatch = computedHash === sig.documentHash
  const keyIdMatch = usedKeyId === sig.keyId
  let ecdsaValid = false
  try {
    ecdsaValid = await verify(key, rsToSignature(sig.signature.r, sig.signature.s), input.bytes)
  } catch {
    ecdsaValid = false
  }
  Object.assign(base, { hashMatch, keyIdMatch, ecdsaValid })

  if (input.filename !== sig.documentFilename) {
    base.warnings.push(
      `Nama berkas (${input.filename}) berbeda dari yang tercatat di signature (${sig.documentFilename}). ` +
        'Nama tidak ikut ditandatangani sehingga tidak memengaruhi validitas.',
    )
  }

  const details: string[] = []
  if (!hashMatch) {
    details.push(`Hash dokumen yang dihitung ulang berbeda dari hash pada signature (${hexDiffCount(computedHash, sig.documentHash)} dari 64 digit hex berbeda).`)
  }
  if (!ecdsaValid) details.push('Verifikasi ECDSA gagal: (r, s) tidak valid untuk dokumen dan public key ini.')
  if (!keyIdMatch) details.push('Key ID pada signature tidak sesuai dengan public key yang dipilih.')

  if (hashMatch && ecdsaValid && keyIdMatch) {
    return {
      ...base, result: 'VALID', failureReason: null, details: [
        'Hash dokumen cocok dengan hash pada signature.',
        'Verifikasi ECDSA berhasil (v = r) dengan public key yang dipilih.',
        'Key ID pada signature sesuai dengan public key.',
      ],
      headline: keySource === 'embedded'
        ? 'VALID secara matematis, tetapi identitas penandatangan belum dipastikan'
        : 'VALID: Dokumen asli & utuh',
    }
  }

  // Alasan utama (untuk headline dan riwayat); seluruh temuan tetap ada di `details`.
  let reason: FailureReason
  if (!hashMatch) reason = 'HASH_MISMATCH'
  else if (!ecdsaValid) reason = keyIdMatch ? 'SIGNATURE_INVALID' : 'KEY_MISMATCH'
  else reason = 'KEY_MISMATCH'
  const report = fail(reason, details)
  if (!hashMatch && ecdsaValid) {
    report.headline = 'TIDAK VALID: Berkas signature telah dimodifikasi (hash tidak sesuai dokumen)'
    report.details.push('Tanda tangan cocok dengan dokumen, tetapi hash yang tertulis di berkas signature telah diubah.')
  }
  return report
}
