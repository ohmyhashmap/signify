import { api } from './api'
import { queryString } from './keys'

export interface ActivityRecord {
  id: string
  action: string
  status: 'SUCCESS' | 'FAILED'
  refFilename: string | null
  createdAt: string
}

export interface ActivityParams {
  from?: string // RFC 3339, inklusif
  to?: string // RFC 3339, eksklusif
  action?: string
  status?: string
  q?: string
  page?: number
  limit?: number
}

export interface ActivityResult {
  activities: ActivityRecord[]
  total: number
  page: number
  limit: number
}

export interface DashboardData {
  stats: {
    documentsSigned: number
    documentsVerified: number
    publicKeys: number
    activeKeys: number
    verificationsValid: number
    verificationsInvalid: number
  }
  recent: ActivityRecord[]
}

export const listActivities = (p: ActivityParams) => api<ActivityResult>(`/activities${queryString({ ...p })}`)
export const getDashboard = () => api<DashboardData>('/dashboard')

/** Melaporkan pembuatan kunci (hanya diketahui browser). Tidak membawa material kunci apa pun. */
export const reportKeyGenerated = () =>
  api<{ message: string }>('/activities', { method: 'POST', body: JSON.stringify({ action: 'KEY_GENERATED' }) })
