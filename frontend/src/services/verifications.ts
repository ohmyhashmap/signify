import { api } from './api'
import type { FailureReason } from '@/utils/crypto/verification'

export interface VerificationLogPayload {
  documentFilename: string
  computedHash: string | null
  claimedHash: string | null
  hashMatch: boolean | null
  ecdsaValid: boolean | null
  result: 'VALID' | 'INVALID'
  failureReason: FailureReason | null
  keyId: string | null
}

/** Melaporkan hasil verifikasi (tanpa dokumen). Server tidak dapat memeriksa ulang laporan ini. */
export const recordVerification = (p: VerificationLogPayload) =>
  api<{ id: string }>('/verifications', { method: 'POST', body: JSON.stringify(p) })
