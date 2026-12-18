// @vitest-environment happy-dom
import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createMemoryHistory, createRouter } from 'vue-router'
import DashboardView from './DashboardView.vue'
import DirectoryView from './DirectoryView.vue'
import HistoryView from './HistoryView.vue'
import InspectorView from './InspectorView.vue'
import KeysView from './KeysView.vue'
import LoginView from './LoginView.vue'
import ProfileView from './ProfileView.vue'
import RegisterView from './RegisterView.vue'
import SignView from './SignView.vue'
import StatusView from './StatusView.vue'
import VerifyView from './VerifyView.vue'
import { useAuthStore } from '@/stores/auth'

type Handler = (url: string) => { status?: number; body: unknown }
let calls: string[] = []

function mockFetch(handler: Handler) {
  calls = []
  vi.stubGlobal('fetch', vi.fn(async (input: string) => {
    calls.push(input)
    const r = handler(input)
    const status = r.status ?? 200
    return { ok: status < 400, status, json: async () => r.body }
  }))
}

const router = () => createRouter({
  history: createMemoryHistory(),
  routes: ['/', '/keys', '/sign', '/history', '/directory', '/login', '/register', '/profile', '/dashboard', '/inspector']
    .map((path) => ({ path, component: { template: '<div />' } }))
    .concat([{ path: '/verify', name: 'verify', component: { template: '<div />' } } as never]),
})

function mountView(view: object, loggedIn = true) {
  const pinia = createPinia()
  setActivePinia(pinia)
  if (loggedIn) useAuthStore().user = { id: '1', email: 'a@mail.com', fullName: 'Alice', emailVerified: false, createdAt: '2026-12-01T00:00:00Z' }
  return mount(view, { global: { plugins: [pinia, router()] }, attachTo: document.body })
}

const key = (over: Record<string, unknown> = {}) => ({
  id: 'k1', keyId: 'ab12'.padEnd(64, '0'), label: 'Laptop', algorithm: 'ECDSA', curve: 'P-256', status: 'active',
  publishedAt: '2026-12-10T08:00:00Z', revokedAt: null, publicKeySpki: 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE',
  ownerName: 'Bob Siregar', ownerEmail: 'b***@mail.com', emailVerified: false, isMine: false, ...over,
})

beforeEach(() => vi.useRealTimers())
afterEach(() => { vi.unstubAllGlobals(); document.body.innerHTML = '' })

describe('DashboardView', () => {
  const stats = { documentsSigned: 3, documentsVerified: 5, publicKeys: 2, activeKeys: 1, verificationsValid: 4, verificationsInvalid: 1 }

  it('menampilkan statistik, aksi cepat, dan aktivitas terbaru', async () => {
    mockFetch(() => ({ body: { stats, recent: [{ id: 'a', action: 'DOC_SIGNED', status: 'SUCCESS', refFilename: 'kontrak.pdf', createdAt: '2026-12-11T09:00:00Z' }] } }))
    const w = mountView(DashboardView)
    expect(w.text()).toContain('Memuat')
    await flushPromises()
    const t = w.text()
    for (const x of ['Dokumen ditandatangani', 'Verifikasi berhasil', 'Verifikasi gagal', 'Generate Key', 'Sign Document', 'Verify Document', 'View Public Keys', 'Penandatanganan dokumen', 'kontrak.pdf', 'Berhasil', '1 aktif', 'Selamat datang, Alice']) expect(t, x).toContain(x)
    expect(calls).toEqual(['/api/dashboard'])
  })

  it('keadaan kosong dan error dengan tombol coba lagi', async () => {
    mockFetch(() => ({ body: { stats: { ...stats, documentsSigned: 0 }, recent: [] } }))
    expect(await (async () => { const w = mountView(DashboardView); await flushPromises(); return w.text() })()).toContain('Belum ada aktivitas')

    mockFetch(() => ({ status: 500, body: { error: 'x' } }))
    const w = mountView(DashboardView)
    await flushPromises()
    expect(w.text()).toContain('Gagal memuat dashboard')
    mockFetch(() => ({ body: { stats, recent: [] } }))
    await w.find('button').trigger('click')
    await flushPromises()
    expect(w.text()).toContain('Dokumen ditandatangani')
  })
})

describe('DirectoryView', () => {
  it('menampilkan pemilik dengan email tersamar & label belum terverifikasi, plus peringatan identitas', async () => {
    mockFetch(() => ({ body: { keys: [key(), key({ id: 'k2', ownerName: 'Saya', isMine: true, status: 'revoked', label: '' })], total: 2, page: 1, limit: 20 } }))
    const w = mountView(DirectoryView)
    await flushPromises()
    const t = w.text()
    expect(t).toContain('Bob Siregar')
    expect(t).toContain('b***@mail.com')
    expect(t).toContain('belum terverifikasi')
    expect(t).toContain('tidak membuktikan identitas dunia nyata')
    expect(t).toContain('Anda')
    expect(t).toContain('Dicabut')
    expect(calls[0]).toBe('/api/public-keys?scope=all&page=1&limit=20')
  })

  it('pencarian memakai debounce dan mengirim q; hanya 1 request untuk ketikan beruntun', async () => {
    mockFetch(() => ({ body: { keys: [key()], total: 1, page: 1, limit: 20 } }))
    vi.useFakeTimers()
    const w = mountView(DirectoryView)
    await flushPromises()
    calls.length = 0
    const input = w.find('input[type=search]')
    for (const v of ['b', 'bo', 'bob']) await input.setValue(v)
    await vi.advanceTimersByTimeAsync(100)
    expect(calls).toHaveLength(0) // belum lewat 350 ms
    await vi.advanceTimersByTimeAsync(400)
    await flushPromises()
    expect(calls).toHaveLength(1)
    expect(calls[0]).toContain('q=bob')
  })

  it('filter status & cakupan, kosong (dengan reset), dan error', async () => {
    mockFetch(() => ({ body: { keys: [], total: 0, page: 1, limit: 20 } }))
    const w = mountView(DirectoryView)
    await flushPromises()
    expect(w.text()).toContain('Belum ada public key yang dipublikasikan')
    await w.findAll('select')[1]!.setValue('revoked')
    await flushPromises()
    expect(calls.at(-1)).toContain('status=revoked')
    expect(w.text()).toContain('Tidak ada public key yang cocok')
    await w.findAll('select')[0]!.setValue('mine')
    await flushPromises()
    expect(calls.at(-1)).toContain('scope=mine')
    expect(calls.at(-1)).toContain('status=revoked')
    await w.findAll('button').find((b) => b.text() === 'Reset filter')!.trigger('click')
    await flushPromises()
    expect(calls.at(-1)).toBe('/api/public-keys?scope=all&page=1&limit=20')

    mockFetch(() => ({ status: 500, body: {} }))
    const e = mountView(DirectoryView)
    await flushPromises()
    expect(e.text()).toContain('Gagal memuat direktori')
  })

  it('detail: PEM, tautan verifikasi dengan Key ID, dan penutupan dengan Escape', async () => {
    mockFetch(() => ({ body: { keys: [key()], total: 1, page: 1, limit: 20 } }))
    const w = mountView(DirectoryView)
    await flushPromises()
    await w.findAll('button').find((b) => b.text() === 'Detail')!.trigger('click')
    const body = document.body.innerHTML
    expect(body).toContain('-----BEGIN PUBLIC KEY-----')
    expect(body).toContain('Verifikasi dokumen dengan kunci ini')
    expect((document.querySelector('textarea') as HTMLTextAreaElement).value).toMatch(/^-----BEGIN PUBLIC KEY-----\n[\s\S]*-----END PUBLIC KEY-----\n$/)
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }))
    await flushPromises()
    expect(document.body.innerHTML).not.toContain('Detail public key')
  })

  it('paginasi: tombol berikutnya meminta halaman 2', async () => {
    mockFetch(() => ({ body: { keys: [key()], total: 45, page: 1, limit: 20 } }))
    const w = mountView(DirectoryView)
    await flushPromises()
    expect(w.text()).toContain('halaman 1 dari 3')
    await w.findAll('button').find((b) => b.text() === 'Berikutnya')!.trigger('click')
    await flushPromises()
    expect(calls.at(-1)).toContain('page=2')
  })
})

describe('HistoryView', () => {
  const act = (over = {}) => ({ id: 'a1', action: 'VERIFY_FAILED', status: 'FAILED', refFilename: 'kontrak.pdf', createdAt: '2026-12-11T09:00:00Z', ...over })

  it('menampilkan baris, label Indonesia, dan status', async () => {
    mockFetch(() => ({ body: { activities: [act(), act({ id: 'a2', action: 'LOGIN', status: 'SUCCESS', refFilename: null })], total: 2, page: 1, limit: 20 } }))
    const w = mountView(HistoryView)
    await flushPromises()
    const t = w.text()
    for (const x of ['Verifikasi gagal', 'kontrak.pdf', 'Gagal', 'Login', 'Berhasil', '2 aktivitas']) expect(t, x).toContain(x)
  })

  it('filter jenis, status, dan rentang tanggal dikirim sebagai parameter (to eksklusif)', async () => {
    mockFetch(() => ({ body: { activities: [], total: 0, page: 1, limit: 20 } }))
    const w = mountView(HistoryView)
    await flushPromises()
    await w.find('#action').setValue('DOC_SIGNED')
    await w.find('#status').setValue('FAILED')
    await w.find('#from').setValue('2026-12-10')
    await w.find('#to').setValue('2026-12-11')
    await flushPromises()
    const url = new URL('http://x' + calls.at(-1)!)
    expect(url.searchParams.get('action')).toBe('DOC_SIGNED')
    expect(url.searchParams.get('status')).toBe('FAILED')
    const from = new Date(url.searchParams.get('from')!)
    const to = new Date(url.searchParams.get('to')!)
    expect([from.getFullYear(), from.getMonth(), from.getDate(), from.getHours()]).toEqual([2026, 11, 10, 0])
    expect([to.getFullYear(), to.getMonth(), to.getDate(), to.getHours()]).toEqual([2026, 11, 12, 0]) // 11 Des inklusif -> 12 Des eksklusif
    expect(w.text()).toContain('Tidak ada aktivitas yang cocok dengan filter')
  })

  it('rentang tanggal terbalik menampilkan peringatan; kosong tanpa filter; error', async () => {
    mockFetch(() => ({ body: { activities: [], total: 0, page: 1, limit: 20 } }))
    const w = mountView(HistoryView)
    await flushPromises()
    expect(w.text()).toContain('Belum ada aktivitas tercatat')
    await w.find('#from').setValue('2026-12-12')
    await w.find('#to').setValue('2026-12-10')
    expect(w.text()).toContain('Tanggal awal tidak boleh setelah tanggal akhir')
    mockFetch(() => ({ status: 500, body: {} }))
    const e = mountView(HistoryView)
    await flushPromises()
    expect(e.text()).toContain('Gagal memuat riwayat')
  })
})

describe('smoke: semua halaman dirender tanpa peringatan Vue', () => {
  it.each([
    ['Status', StatusView, false], ['Login', LoginView, false], ['Register', RegisterView, false], ['Profil', ProfileView, true],
    ['Keys', KeysView, true], ['Sign', SignView, true], ['Verify (login)', VerifyView, true], ['Verify (tamu)', VerifyView, false], ['Inspector', InspectorView, false],
  ])('%s', async (_n, view, loggedIn) => {
    mockFetch((url) => (url.includes('/health') ? { body: { status: 'ok', database: 'up', time: 'x' } } : { body: { keys: [], total: 0 } }))
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {})
    const w = mountView(view as object, loggedIn as boolean)
    await flushPromises()
    expect(w.html().length).toBeGreaterThan(100)
    expect(warn.mock.calls.filter((c) => String(c[0]).includes('Vue warn'))).toEqual([])
    warn.mockRestore()
  })

  it('Verify (tamu): opsi direktori dan kunci milik saya dinonaktifkan', async () => {
    mockFetch(() => ({ body: { keys: [], total: 0 } }))
    const w = mountView(VerifyView, false)
    await flushPromises()
    const radios = w.findAll('input[type=radio]')
    expect(radios.find((r) => r.attributes('value') === 'directory')!.attributes('disabled')).toBeDefined()
    expect(radios.find((r) => r.attributes('value') === 'published')!.attributes('disabled')).toBeDefined()
    expect(radios.find((r) => r.attributes('value') === 'uploaded')!.attributes('disabled')).toBeUndefined()
    expect(calls).toEqual([]) // tamu tidak memanggil API apa pun
  })
})
