export const ACTION_LABELS: Record<string, string> = {
  KEY_GENERATED: 'Generate Key',
  KEY_PUBLISHED: 'Publikasi Public Key',
  KEY_REVOKED: 'Pencabutan Public Key',
  DOC_SIGNED: 'Penandatanganan dokumen',
  DOC_VERIFIED: 'Verifikasi dokumen',
  VERIFY_FAILED: 'Verifikasi gagal',
  LOGIN: 'Login',
  LOGOUT: 'Logout',
}

export const actionLabel = (a: string): string => ACTION_LABELS[a] ?? a

export const fmtDateTime = (iso: string): string =>
  new Date(iso).toLocaleString('id-ID', { dateStyle: 'medium', timeStyle: 'short' })

const DAY = /^(\d{4})-(\d{2})-(\d{2})$/

/** Tanggal lokal "YYYY-MM-DD" -> awal hari lokal sebagai ISO; tidak valid -> undefined. */
export function startOfLocalDayISO(day: string): string | undefined {
  const m = DAY.exec(day)
  if (!m) return undefined
  const d = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), 0, 0, 0, 0)
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString()
}

/** Tanggal akhir INKLUSIF (pilihan pengguna) -> batas EKSKLUSIF: awal hari berikutnya. */
export function endExclusiveLocalDayISO(day: string): string | undefined {
  const m = DAY.exec(day)
  if (!m) return undefined
  const d = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]) + 1, 0, 0, 0, 0)
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString()
}

export const pageCount = (total: number, limit: number): number => Math.max(1, Math.ceil(total / Math.max(1, limit)))
