import { describe, expect, it } from 'vitest'
import { actionLabel, endExclusiveLocalDayISO, pageCount, startOfLocalDayISO } from './activity'
import { queryString } from '@/services/keys'

describe('activity utils', () => {
  it('label aktivitas dalam bahasa Indonesia; aksi tak dikenal ditampilkan apa adanya', () => {
    expect(actionLabel('DOC_SIGNED')).toBe('Penandatanganan dokumen')
    expect(actionLabel('VERIFY_FAILED')).toBe('Verifikasi gagal')
    expect(actionLabel('ANEH')).toBe('ANEH')
  })

  it('rentang tanggal lokal: awal inklusif, akhir eksklusif = awal hari berikutnya', () => {
    const from = startOfLocalDayISO('2026-12-11')!
    const toSameDay = endExclusiveLocalDayISO('2026-12-11')!
    const diffH = (new Date(toSameDay).getTime() - new Date(from).getTime()) / 3_600_000
    expect(diffH).toBeGreaterThanOrEqual(23)
    expect(diffH).toBeLessThanOrEqual(25)
    expect(new Date(from).getHours()).toBe(0)
    expect(endExclusiveLocalDayISO('2026-12-31')).toBeDefined() // melewati batas bulan/tahun
    expect(new Date(endExclusiveLocalDayISO('2026-12-31')!).getFullYear()).toBe(2027)
  })

  it('tanggal tidak valid -> undefined (filter diabaikan)', () => {
    for (const bad of ['', 'kemarin', '2026-13-45x', '11/12/2026']) {
      expect(startOfLocalDayISO(bad)).toBeUndefined()
      expect(endExclusiveLocalDayISO(bad)).toBeUndefined()
    }
  })

  it('pageCount dan queryString', () => {
    expect(pageCount(0, 20)).toBe(1)
    expect(pageCount(20, 20)).toBe(1)
    expect(pageCount(21, 20)).toBe(2)
    expect(queryString({ q: 'a b&c', status: '', page: 2, scope: undefined })).toBe('?q=a+b%26c&page=2')
    expect(queryString({})).toBe('')
  })
})
