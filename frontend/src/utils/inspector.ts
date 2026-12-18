/**
 * Data untuk Cryptography Inspector. Fungsi di sini hanya MENERIMA nilai publik
 * (hash, r, s, public key); private key (d) dan nonce k tidak pernah masuk ke struktur ini.
 */
import { fromBase64, toBase64, toHex } from './crypto/encoding'
import { hexToBase64Of, type SignatureFile } from './crypto/signatureFile'
import type { SigningResult } from './crypto/signing'
import type { VerificationReport } from './crypto/verification'

export type InspectorStatus = 'VALID' | 'INVALID' | 'SIGNED' | 'NOT_VERIFIED'

export interface InspectorData {
  documentName: string | null
  documentSize: number | null
  hashHex: string | null
  /** 'computed' = dihitung dari dokumen di browser; 'signature' = hanya klaim dari berkas signature. */
  hashSource: 'computed' | 'signature'
  /** Hash tertulis di signature, untuk dibandingkan dengan hash yang dihitung. */
  claimedHashHex: string | null
  hashBase64: string | null
  rHex: string | null
  sHex: string | null
  qX: string | null
  qY: string | null
  /** Titik kurva tidak terkompresi: 04 ‖ X(32 byte) ‖ Y(32 byte), hex. */
  qPointHex: string | null
  keyId: string | null
  curve: string
  algorithm: string
  signatureFormat: string
  hashAlgorithm: string
  timestamp: string | null
  status: InspectorStatus
  statusText: string
}

const PARAMS = {
  curve: 'NIST P-256 (secp256r1), 256-bit',
  algorithm: 'ECDSA',
  signatureFormat: 'IEEE P1363 (r‖s, 64 byte)',
  hashAlgorithm: 'SHA-256',
} as const

export function base64UrlToBytes(s: string): Uint8Array<ArrayBuffer> {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/')
  return fromBase64(b64 + '='.repeat((4 - (b64.length % 4)) % 4))
}

/** 04 ‖ X ‖ Y (hex). Mengembalikan null bila koordinat bukan 32 byte. */
export function uncompressedPointHex(x: string, y: string): string | null {
  try {
    const bx = base64UrlToBytes(x)
    const by = base64UrlToBytes(y)
    if (bx.length !== 32 || by.length !== 32) return null
    return '04' + toHex(bx) + toHex(by)
  } catch {
    return null
  }
}

const empty = (): InspectorData => ({
  documentName: null, documentSize: null, hashHex: null, hashSource: 'signature', claimedHashHex: null,
  hashBase64: null, rHex: null, sHex: null, qX: null, qY: null, qPointHex: null, keyId: null,
  timestamp: null, status: 'NOT_VERIFIED', statusText: '', ...PARAMS,
})

function fillFromFile(d: InspectorData, f: SignatureFile) {
  d.rHex = f.signature.r
  d.sHex = f.signature.s
  d.qX = f.signerPublicKey.x
  d.qY = f.signerPublicKey.y
  d.qPointHex = uncompressedPointHex(f.signerPublicKey.x, f.signerPublicKey.y)
  d.keyId = f.keyId
  d.timestamp = f.timestamp
  d.claimedHashHex = f.documentHash
}

export function fromSigning(res: SigningResult, documentName: string, documentSize: number): InspectorData {
  const d = empty()
  fillFromFile(d, res.file)
  Object.assign(d, {
    documentName, documentSize, hashHex: res.hashHex, hashSource: 'computed', claimedHashHex: null,
    hashBase64: res.hashBase64, status: 'SIGNED',
    statusText: 'Signature dibuat dan lolos pemeriksaan otomatis. Belum diverifikasi oleh pihak lain.',
  })
  return d
}

export function fromVerification(report: VerificationReport, documentName: string, documentSize: number): InspectorData {
  const d = empty()
  if (report.signatureFile) fillFromFile(d, report.signatureFile)
  Object.assign(d, {
    documentName, documentSize, hashHex: report.computedHash, hashSource: 'computed',
    claimedHashHex: report.claimedHash, hashBase64: hexToBase64Of(report.computedHash),
    keyId: report.usedKeyId ?? report.claimedKeyId, status: report.result, statusText: report.headline,
  })
  return d
}

/** Inspeksi berkas signature saja, atau dengan dokumen (hash dibandingkan, tanpa verifikasi ECDSA). */
export function fromSignatureFile(
  file: SignatureFile,
  opts: { documentName?: string; documentSize?: number; computedHash?: string } = {},
): InspectorData {
  const d = empty()
  fillFromFile(d, file)
  if (opts.computedHash) {
    Object.assign(d, {
      documentName: opts.documentName ?? null, documentSize: opts.documentSize ?? null,
      hashHex: opts.computedHash, hashSource: 'computed', hashBase64: hexToBase64Of(opts.computedHash),
    })
    d.statusText = opts.computedHash === file.documentHash
      ? 'Hash dokumen cocok dengan hash pada signature, tetapi ECDSA belum diverifikasi (pilih public key di Verify Document).'
      : 'Hash dokumen BERBEDA dari hash pada signature. ECDSA belum diverifikasi.'
  } else {
    Object.assign(d, { documentName: file.documentFilename, hashHex: file.documentHash, hashSource: 'signature', hashBase64: hexToBase64Of(file.documentHash) })
    d.statusText = 'Hanya membaca isi berkas signature. Unggah dokumen dan public key untuk verifikasi.'
  }
  return d
}

export { toBase64 }
