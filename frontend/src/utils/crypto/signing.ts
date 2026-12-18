import { DocumentError } from '../documents'
import {
  exportPublicJwk, exportPublicSpki, keyIdFromSpki, sha256, sign, verify,
} from './ecdsa'
import { toBase64, toHex } from './encoding'
import { buildSignatureFile, serializeSignatureFile, signatureToRs, type SignatureFile } from './signatureFile'

export interface SigningResult {
  file: SignatureFile
  json: string
  hashHex: string
  hashBase64: string
  rHex: string
  sHex: string
  keyId: string
  /** Hasil verifikasi segera setelah menandatangani (pemeriksaan kewarasan). */
  selfCheckPassed: true
}

/**
 * Menandatangani dokumen:
 *  - SHA-256 dihitung TERPISAH hanya untuk ditampilkan/disimpan di JSON (Inspector).
 *  - ECDSA sign menerima BYTE DOKUMEN ASLI; Web Crypto meng-hash SHA-256 secara internal.
 *    Digest tidak pernah diberikan ke sign() agar tidak ter-hash dua kali.
 */
export async function signDocument(a: {
  bytes: Uint8Array<ArrayBuffer>
  filename: string
  signingKey: CryptoKey
  publicKey: CryptoKey
}): Promise<SigningResult> {
  if (a.bytes.length === 0) throw new DocumentError('Berkas kosong tidak dapat ditandatangani.')

  const spki = await exportPublicSpki(a.publicKey)
  const keyId = await keyIdFromSpki(spki)
  const hash = await sha256(a.bytes)
  const signature = await sign(a.signingKey, a.bytes)

  // Self-check: pastikan signature yang baru dibuat lolos verifikasi dengan public key pasangannya.
  if (!(await verify(a.publicKey, signature, a.bytes))) {
    throw new Error('Pemeriksaan otomatis gagal: private key tidak berpasangan dengan public key.')
  }

  const file = buildSignatureFile({
    filename: a.filename,
    hashHex: toHex(hash),
    signature,
    timestamp: new Date().toISOString(),
    publicJwk: await exportPublicJwk(a.publicKey),
    keyId,
  })
  const { r, s } = signatureToRs(signature)
  return {
    file, json: serializeSignatureFile(file), hashHex: toHex(hash), hashBase64: toBase64(hash),
    rHex: r, sHex: s, keyId, selfCheckPassed: true,
  }
}
