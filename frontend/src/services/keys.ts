import { api } from './api'

export interface PublicKeyRecord {
  id: string
  keyId: string
  label: string
  algorithm: string
  curve: string
  status: 'active' | 'revoked'
  publishedAt: string
  revokedAt: string | null
  publicKeySpki: string
  /** Hanya pada hasil direktori. Email pemilik selalu tersamar oleh server. */
  ownerName?: string
  ownerEmail?: string
  emailVerified?: boolean
  isMine?: boolean
}

export interface PublishPayload {
  publicKeySpki: string // base64 DER SPKI
  label: string
  nonce: string
  signature: string // base64 dari 64 byte r‖s
}

export const getChallenge = () => api<{ nonce: string; expiresAt: string }>('/public-keys/challenge')

export const publishKey = (p: PublishPayload) =>
  api<PublicKeyRecord>('/public-keys', { method: 'POST', body: JSON.stringify(p) })

export const listMyKeys = async () => (await api<{ keys: PublicKeyRecord[] }>('/public-keys')).keys

export const revokeKey = (id: string) =>
  api<PublicKeyRecord>(`/public-keys/${encodeURIComponent(id)}`, { method: 'DELETE' })

export interface KeySearchParams {
  scope?: 'mine' | 'all'
  q?: string
  status?: '' | 'active' | 'revoked'
  page?: number
  limit?: number
}

export interface KeySearchResult {
  keys: PublicKeyRecord[]
  total: number
  page: number
  limit: number
}

export const queryString = (params: Record<string, string | number | undefined>): string => {
  const qs = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== '') qs.set(k, String(v))
  const s = qs.toString()
  return s ? `?${s}` : ''
}

export const searchKeys = (p: KeySearchParams) => api<KeySearchResult>(`/public-keys${queryString({ ...p })}`)
