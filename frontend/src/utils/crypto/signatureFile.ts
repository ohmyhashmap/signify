/**
 * Format berkas tanda tangan terpisah (detached) SIGNIFY v1.0.
 *
 * PENTING: yang ditandatangani HANYA byte dokumen. Field documentFilename, timestamp, dan
 * signerPublicKey TIDAK terlindungi oleh tanda tangan: ketiganya informasi dari penandatangan
 * yang bisa diubah siapa pun. Kepercayaan pada kunci berasal dari public key yang dipilih verifier,
 * dan timestamp bukan bukti waktu tepercaya.
 */
import { fromBase64, toHex } from './encoding'

export const SIGNATURE_VERSION = '1.0'
const MAX_FILE_CHARS = 20_000

export interface SignatureFile {
  version: typeof SIGNATURE_VERSION
  documentFilename: string
  hashAlgorithm: 'SHA-256'
  documentHash: string // hex huruf kecil, 64 karakter
  signatureAlgorithm: 'ECDSA'
  curve: 'P-256'
  signatureFormat: 'IEEE-P1363'
  signature: { r: string; s: string } // masing-masing hex 64 karakter (32 byte)
  timestamp: string // ISO 8601; klaim penandatangan
  signerPublicKey: { kty: 'EC'; crv: 'P-256'; x: string; y: string }
  keyId: string // hex SHA-256 dari SPKI DER
}

export type SignatureFileErrorCode =
  | 'INVALID_JSON'
  | 'INVALID_STRUCTURE'
  | 'UNSUPPORTED_VERSION'
  | 'UNSUPPORTED_ALGORITHM'
  | 'INVALID_VALUE'

export class SignatureFileError extends Error {
  constructor(public code: SignatureFileErrorCode, message: string) {
    super(message)
  }
}

const HEX64 = /^[0-9a-f]{64}$/
const B64URL43 = /^[A-Za-z0-9_-]{43}$/

/** Memecah 64 byte r‖s (P1363) menjadi r dan s dalam hex. */
export function signatureToRs(sig: Uint8Array): { r: string; s: string } {
  if (sig.length !== 64) throw new SignatureFileError('INVALID_VALUE', 'Signature harus 64 byte')
  return { r: toHex(sig.slice(0, 32)), s: toHex(sig.slice(32)) }
}

/** Menyatukan r dan s (hex) kembali menjadi 64 byte r‖s untuk verifikasi. */
export function rsToSignature(r: string, s: string): Uint8Array<ArrayBuffer> {
  if (!HEX64.test(r) || !HEX64.test(s)) throw new SignatureFileError('INVALID_VALUE', 'Nilai r/s harus 64 digit hex')
  const out = new Uint8Array(64)
  for (let i = 0; i < 32; i++) {
    out[i] = parseInt(r.slice(i * 2, i * 2 + 2), 16)
    out[32 + i] = parseInt(s.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

export const hexToBase64Of = (hex: string): string => {
  const bytes = new Uint8Array(hex.length / 2)
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  let bin = ''
  for (const b of bytes) bin += String.fromCharCode(b)
  return btoa(bin)
}

export function buildSignatureFile(p: {
  filename: string
  hashHex: string
  signature: Uint8Array
  timestamp: string
  publicJwk: JsonWebKey
  keyId: string
}): SignatureFile {
  const { x, y } = p.publicJwk
  if (!x || !y) throw new SignatureFileError('INVALID_VALUE', 'Public key tidak lengkap')
  return {
    version: SIGNATURE_VERSION,
    documentFilename: p.filename,
    hashAlgorithm: 'SHA-256',
    documentHash: p.hashHex,
    signatureAlgorithm: 'ECDSA',
    curve: 'P-256',
    signatureFormat: 'IEEE-P1363',
    signature: signatureToRs(p.signature),
    timestamp: p.timestamp,
    signerPublicKey: { kty: 'EC', crv: 'P-256', x, y },
    keyId: p.keyId,
  }
}

export const serializeSignatureFile = (f: SignatureFile): string => JSON.stringify(f, null, 2) + '\n'

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)

/** Memvalidasi ketat berkas signature dari sumber tak tepercaya. Melempar SignatureFileError spesifik. */
export function parseSignatureFile(text: string): SignatureFile {
  if (text.length > MAX_FILE_CHARS) throw new SignatureFileError('INVALID_STRUCTURE', 'Berkas signature terlalu besar')
  let raw: unknown
  try {
    raw = JSON.parse(text)
  } catch {
    throw new SignatureFileError('INVALID_JSON', 'Berkas signature bukan JSON yang valid')
  }
  if (!isObject(raw)) throw new SignatureFileError('INVALID_STRUCTURE', 'Struktur signature tidak valid')

  const str = (k: string): string => {
    const v = raw[k]
    if (typeof v !== 'string') throw new SignatureFileError('INVALID_STRUCTURE', `Field "${k}" hilang atau bukan teks`)
    return v
  }

  if (str('version') !== SIGNATURE_VERSION) {
    throw new SignatureFileError('UNSUPPORTED_VERSION', `Versi berkas tidak didukung: ${String(raw.version)}`)
  }
  if (str('hashAlgorithm') !== 'SHA-256') throw new SignatureFileError('UNSUPPORTED_ALGORITHM', 'Algoritma hash harus SHA-256')
  if (str('signatureAlgorithm') !== 'ECDSA') throw new SignatureFileError('UNSUPPORTED_ALGORITHM', 'Algoritma tanda tangan harus ECDSA')
  if (str('curve') !== 'P-256') throw new SignatureFileError('UNSUPPORTED_ALGORITHM', 'Kurva harus P-256')
  if (str('signatureFormat') !== 'IEEE-P1363') throw new SignatureFileError('UNSUPPORTED_ALGORITHM', 'Format signature harus IEEE-P1363')

  const filename = str('documentFilename')
  if (filename.length > 255) throw new SignatureFileError('INVALID_VALUE', 'Nama berkas terlalu panjang')
  const documentHash = str('documentHash')
  if (!HEX64.test(documentHash)) throw new SignatureFileError('INVALID_VALUE', 'documentHash harus 64 digit hex huruf kecil')
  const keyId = str('keyId')
  if (!HEX64.test(keyId)) throw new SignatureFileError('INVALID_VALUE', 'keyId harus 64 digit hex huruf kecil')
  const timestamp = str('timestamp')
  if (!/^\d{4}-\d{2}-\d{2}T/.test(timestamp) || Number.isNaN(Date.parse(timestamp))) {
    throw new SignatureFileError('INVALID_VALUE', 'timestamp bukan tanggal ISO 8601 yang valid')
  }

  const sig = raw.signature
  if (!isObject(sig) || typeof sig.r !== 'string' || typeof sig.s !== 'string') {
    throw new SignatureFileError('INVALID_STRUCTURE', 'Field "signature" harus berisi r dan s')
  }
  if (!HEX64.test(sig.r) || !HEX64.test(sig.s)) throw new SignatureFileError('INVALID_VALUE', 'r dan s harus 64 digit hex huruf kecil')

  const pk = raw.signerPublicKey
  if (!isObject(pk) || pk.kty !== 'EC' || pk.crv !== 'P-256' || typeof pk.x !== 'string' || typeof pk.y !== 'string') {
    throw new SignatureFileError('INVALID_STRUCTURE', 'signerPublicKey harus JWK EC P-256')
  }
  if (!B64URL43.test(pk.x) || !B64URL43.test(pk.y)) throw new SignatureFileError('INVALID_VALUE', 'Koordinat public key tidak valid')

  return {
    version: SIGNATURE_VERSION,
    documentFilename: filename,
    hashAlgorithm: 'SHA-256',
    documentHash,
    signatureAlgorithm: 'ECDSA',
    curve: 'P-256',
    signatureFormat: 'IEEE-P1363',
    signature: { r: sig.r, s: sig.s },
    timestamp,
    signerPublicKey: { kty: 'EC', crv: 'P-256', x: pk.x, y: pk.y },
    keyId,
  }
}

export { fromBase64 }
