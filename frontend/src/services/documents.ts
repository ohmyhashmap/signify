import { api } from './api'

export interface SignedMetadata {
  filename: string
  mimeType: string
  sizeBytes: number
  sha256: string // hex
  keyId: string
  r: string // hex
  s: string // hex
  signedAt: string // ISO 8601 (klaim penandatangan)
}

/** Mengirim metadata saja. Isi dokumen dan private key tidak pernah dikirim. */
export const recordSigned = (m: SignedMetadata) =>
  api<{ id: string }>('/documents/metadata', { method: 'POST', body: JSON.stringify(m) })
