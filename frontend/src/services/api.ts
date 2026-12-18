/** Klien HTTP tipis. Semua request ke backend lewat satu tempat ini. */
export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message)
  }
}

// Token CSRF hanya disimpan di memori (bukan localStorage).
let csrfToken: string | null = null

async function loadCsrf(): Promise<void> {
  const res = await fetch('/api/auth/csrf', { credentials: 'include' })
  if (!res.ok) throw new ApiError(res.status, 'Gagal menyiapkan sesi aman')
  csrfToken = ((await res.json()) as { csrfToken: string }).csrfToken
}

export async function api<T>(path: string, init: RequestInit = {}, retry = true): Promise<T> {
  const method = (init.method ?? 'GET').toUpperCase()
  const mutating = !['GET', 'HEAD', 'OPTIONS'].includes(method)
  if (mutating && !csrfToken) await loadCsrf()

  const headers: Record<string, string> = { 'Content-Type': 'application/json' }
  if (mutating && csrfToken) headers['X-CSRF-Token'] = csrfToken

  const res = await fetch(`/api${path}`, {
    ...init,
    credentials: 'include', // cookie sesi httpOnly
    headers: { ...headers, ...(init.headers as Record<string, string> | undefined) },
  })

  // Token CSRF kedaluwarsa/hilang: ambil yang baru lalu ulangi sekali.
  if (res.status === 403 && mutating && retry) {
    csrfToken = null
    return api<T>(path, init, false)
  }
  if (!res.ok) {
    let message = `HTTP ${res.status}`
    try {
      const body = (await res.json()) as { error?: string }
      if (body.error) message = body.error
    } catch {
      /* body bukan JSON */
    }
    throw new ApiError(res.status, message)
  }
  return (await res.json()) as T
}
