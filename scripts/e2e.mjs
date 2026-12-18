// Uji end-to-end SIGNIFY terhadap backend yang SEDANG BERJALAN (+ PostgreSQL sungguhan).
// Pemakaian:  node scripts/e2e.mjs            (BASE_URL default http://127.0.0.1:8080)
// Setiap pengguna uji memakai alamat IP sumber 127.0.0.x berbeda agar rate limit per-IP tidak saling mengganggu.
// Kripto memakai Web Crypto bawaan Node (sama seperti browser). Private key tidak pernah dikirim.
import { createHash, createHmac, randomBytes } from 'node:crypto'
import http from 'node:http'

const BASE = new URL(process.env.BASE_URL ?? 'http://127.0.0.1:8080')
const ORIGIN_OK = process.env.ALLOWED_ORIGIN ?? 'http://localhost:5173'
const { subtle } = globalThis.crypto
const enc = (s) => new TextEncoder().encode(s)
const b64 = (u8) => Buffer.from(u8).toString('base64')
const hex = (u8) => Buffer.from(u8).toString('hex')
const sha256hex = (u8) => createHash('sha256').update(u8).digest('hex')
const b64url = (o) => Buffer.from(typeof o === 'string' ? o : JSON.stringify(o)).toString('base64url')

// ---------- HTTP ----------
function rawRequest({ method, path, headers, body, ip }) {
  return new Promise((resolve, reject) => {
    const go = (localAddress) => {
      const req = http.request({ hostname: BASE.hostname, port: BASE.port, path, method, headers, localAddress }, (res) => {
        const chunks = []
        res.on('data', (c) => chunks.push(c))
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8')
          let json = null
          try { json = JSON.parse(text) } catch { /* bukan JSON */ }
          resolve({ status: res.statusCode, headers: res.headers, text, json })
        })
      })
      req.on('error', (e) => (localAddress && e.code === 'EADDRNOTAVAIL' ? go(undefined) : reject(e)))
      if (body !== undefined) req.write(body)
      req.end()
    }
    go(ip)
  })
}

const sentBodies = [] // semua body yang dikirim klien: dipakai untuk memeriksa kebocoran private key

class Session {
  constructor(ip) { this.ip = ip; this.jar = new Map(); this.csrf = null }
  cookieHeader() { return [...this.jar].map(([k, v]) => `${k}=${v}`).join('; ') }
  absorb(res) {
    for (const sc of [].concat(res.headers['set-cookie'] ?? [])) {
      const [pair, ...attrs] = sc.split(';')
      const i = pair.indexOf('=')
      const k = pair.slice(0, i).trim(), v = pair.slice(i + 1).trim()
      if (v === '' || attrs.some((a) => /^\s*max-age=(0|-\d+)/i.test(a))) this.jar.delete(k)
      else this.jar.set(k, v)
    }
  }
  async call(method, path, body, { csrf = true, headers = {}, rawBody } = {}) {
    const mutating = !['GET', 'HEAD', 'OPTIONS'].includes(method)
    if (mutating && csrf && !this.csrf) await this.loadCsrf()
    const h = { ...headers }
    const payload = rawBody ?? (body === undefined ? undefined : JSON.stringify(body))
    if (payload !== undefined) { h['Content-Type'] ??= 'application/json'; h['Content-Length'] = Buffer.byteLength(payload); sentBodies.push(payload) }
    if (mutating && csrf && this.csrf) h['X-CSRF-Token'] = this.csrf
    const ck = this.cookieHeader()
    if (ck) h.Cookie = ck
    const res = await rawRequest({ method, path, headers: h, body: payload, ip: this.ip })
    this.absorb(res)
    return res
  }
  async loadCsrf() { const r = await this.call('GET', '/api/auth/csrf'); this.csrf = r.json.csrfToken }
}
const S = (n) => new Session(`127.0.0.${n}`)
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

// ---------- Kripto ----------
const secrets = new Set()
async function newKey(curve = 'P-256') {
  const kp = await subtle.generateKey({ name: 'ECDSA', namedCurve: curve }, true, ['sign', 'verify'])
  const spki = new Uint8Array(await subtle.exportKey('spki', kp.publicKey))
  const d = (await subtle.exportKey('jwk', kp.privateKey)).d
  secrets.add(d)
  return { kp, spkiB64: b64(spki), keyId: sha256hex(spki) }
}
const sign = async (k, bytes) => new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, k.kp.privateKey, bytes))
async function publish(sess, key, label = 'e2e', { signer = key, nonce: fixedNonce } = {}) {
  const nonce = fixedNonce ?? (await sess.call('GET', '/api/public-keys/challenge')).json.nonce
  const sig = await sign(signer, enc(`signify:publish:v1:${nonce}:${key.keyId}`))
  return sess.call('POST', '/api/public-keys', { publicKeySpki: key.spkiB64, label, nonce, signature: b64(sig) })
}
async function docMeta(key, bytes, over = {}) {
  const sig = await sign(key, bytes)
  return { filename: 'kontrak.pdf', mimeType: 'application/pdf', sizeBytes: bytes.length, sha256: sha256hex(bytes), keyId: key.keyId,
    r: hex(sig.slice(0, 32)), s: hex(sig.slice(32)), signedAt: new Date().toISOString(), ...over }
}

// ---------- Kerangka tes ----------
let failed = 0, passed = 0
const section = (t) => console.log(`\n${t}`)
async function test(name, fn) {
  try { await fn(); passed++; console.log(`  ✓ ${name}`) } catch (e) { failed++; console.log(`  ✗ ${name}\n      ${e.message}`) }
}
const eq = (got, want, m = '') => { if (got !== want) throw new Error(`${m} diharapkan ${JSON.stringify(want)}, didapat ${JSON.stringify(got)}`) }
const ok = (c, m) => { if (!c) throw new Error(m) }
const status = (r, want, m = '') => eq(r.status, want, `${m} status HTTP (isi: ${r.text.slice(0, 120)})`)
const errIncludes = (r, frag) => ok(String(r.json?.error ?? '').includes(frag), `pesan error harus memuat "${frag}", didapat ${JSON.stringify(r.json)}`)

const run = randomBytes(4).toString('hex')
const emailA = `e2e-alice-${run}@example.test`, emailB = `e2e-bob-${run}@example.test`
const PASS = 'kata-sandi-uji-123'

console.log(`SIGNIFY E2E → ${BASE.origin}  (run ${run})`)

// ===================================================================
section('A. Infrastruktur dan header keamanan')
const anon = S(10)
await test('health: backend ok dan database up', async () => {
  const r = await anon.call('GET', '/api/health')
  status(r, 200); eq(r.json.status, 'ok'); eq(r.json.database, 'up')
})
await test('header keamanan terpasang', async () => {
  const h = (await anon.call('GET', '/api/health')).headers
  eq(h['x-content-type-options'], 'nosniff'); eq(h['x-frame-options'], 'DENY')
  eq(h['cache-control'], 'no-store'); ok(String(h['content-security-policy']).includes("default-src 'none'"), 'CSP tidak ada')
})
await test('CORS: origin asing ditolak, origin sah diizinkan dengan kredensial', async () => {
  const evil = await anon.call('GET', '/api/health', undefined, { headers: { Origin: 'https://evil.example' } })
  eq(evil.headers['access-control-allow-origin'], undefined, 'origin asing tidak boleh mendapat ACAO')
  const good = await anon.call('GET', '/api/health', undefined, { headers: { Origin: ORIGIN_OK } })
  eq(good.headers['access-control-allow-origin'], ORIGIN_OK)
  eq(good.headers['access-control-allow-credentials'], 'true')
})
await test('endpoint terproteksi menolak permintaan tanpa sesi (401)', async () => {
  for (const [m, p] of [['GET', '/api/auth/me'], ['GET', '/api/public-keys'], ['GET', '/api/public-keys/challenge'], ['GET', '/api/dashboard'],
    ['GET', '/api/activities'], ['POST', '/api/documents/metadata'], ['POST', '/api/verifications'], ['POST', '/api/public-keys'], ['DELETE', '/api/public-keys/x'], ['POST', '/api/auth/logout']]) {
    const r = await anon.call(m, p, m === 'GET' ? undefined : {})
    eq(r.status, 401, `${m} ${p}`)
  }
})

// ===================================================================
section('B. Autentikasi')
const A = S(11), B = S(12)
let idA, idB
await test('register: 201, tanpa password/hash di respons', async () => {
  const r = await A.call('POST', '/api/auth/register', { email: emailA, fullName: 'Alice E2E', password: PASS })
  status(r, 201); idA = r.json.id
  ok(!/password|hash/i.test(r.text), 'respons tidak boleh memuat password/hash')
  eq(r.json.email, emailA)
  const rb = await B.call('POST', '/api/auth/register', { email: emailB, fullName: 'Bob E2E', password: PASS })
  status(rb, 201); idB = rb.json.id
})
await test('login: cookie sesi HttpOnly + SameSite, token tidak ada di body', async () => {
  const r = await A.call('POST', '/api/auth/login', { email: emailA, password: PASS })
  status(r, 200)
  const sc = [].concat(r.headers['set-cookie']).find((c) => c.startsWith('signify_session='))
  ok(sc, 'cookie signify_session tidak ada')
  ok(/HttpOnly/i.test(sc), 'cookie sesi harus HttpOnly'); ok(/SameSite=Lax/i.test(sc), 'cookie sesi harus SameSite=Lax')
  ok(!r.text.includes(A.jar.get('signify_session')), 'token tidak boleh ada di body')
  const rb = await B.call('POST', '/api/auth/login', { email: emailB, password: PASS })
  status(rb, 200)
})
await test('/auth/me mengembalikan pengguna yang login', async () => {
  const r = await A.call('GET', '/api/auth/me'); status(r, 200); eq(r.json.email, emailA); eq(r.json.id, idA)
})
const bad1 = S(13)
await test('login salah: pesan generik, tidak membedakan akun ada/tidak (anti enumerasi)', async () => {
  const wrong = await bad1.call('POST', '/api/auth/login', { email: emailA, password: 'salah-salah-salah' })
  const unknown = await bad1.call('POST', '/api/auth/login', { email: `tidak-ada-${run}@example.test`, password: 'salah-salah-salah' })
  status(wrong, 401); status(unknown, 401)
  eq(wrong.text, unknown.text, 'respons harus identik')
})
await test('percobaan injeksi SQL pada login tidak menyebabkan 500', async () => {
  const r = await bad1.call('POST', '/api/auth/login', { email: "' OR '1'='1' --", password: "' OR '1'='1" })
  ok(r.status === 401 || r.status === 400, `status ${r.status}`)
})
const bad2 = S(14)
await test('validasi registrasi: email tidak valid, nama pendek, password pendek', async () => {
  let r = await bad2.call('POST', '/api/auth/register', { email: 'bukan-email', fullName: 'Nama Baik', password: PASS }); status(r, 400); errIncludes(r, 'email')
  r = await bad2.call('POST', '/api/auth/register', { email: `x-${run}@example.test`, fullName: 'A', password: PASS }); status(r, 400); errIncludes(r, 'Nama')
  r = await bad2.call('POST', '/api/auth/register', { email: `x-${run}@example.test`, fullName: 'Nama Baik', password: 'pendek' }); status(r, 400); errIncludes(r, 'Password')
})
await test('registrasi email yang sama (beda huruf besar) -> 409', async () => {
  const r = await bad2.call('POST', '/api/auth/register', { email: emailA.toUpperCase(), fullName: 'Penyusup', password: PASS }); status(r, 409)
})
await test('registrasi tanpa token CSRF -> 403', async () => {
  const r = await bad2.call('POST', '/api/auth/register', { email: `y-${run}@example.test`, fullName: 'Tanpa Csrf', password: PASS }, { csrf: false }); status(r, 403)
})
const bad3 = S(15)
await test('password sangat panjang (>128) ditolak', async () => {
  const r = await bad3.call('POST', '/api/auth/register', { email: `z-${run}@example.test`, fullName: 'Panjang', password: 'x'.repeat(200) }); status(r, 400)
})
await test('rate limit: brute-force login menghasilkan 429', async () => {
  const bf = S(16); const codes = []
  for (let i = 0; i < 10; i++) codes.push((await bf.call('POST', '/api/auth/login', { email: emailA, password: `salah-${i}-salah-salah` })).status)
  ok(codes.includes(429), `harus ada 429, didapat ${codes.join(',')}`)
  ok(codes.slice(0, 3).every((c) => c === 401), 'percobaan awal masih 401')
})

// ===================================================================
section('C. Token sesi palsu / manipulasi JWT')
await test('token alg=none, secret salah, dan pengguna tak ada ditolak', async () => {
  const exp = Math.floor(Date.now() / 1000) + 3600
  const payload = { sub: idA, tv: 0, iss: 'signify', exp }
  const tokens = {
    'alg=none': `${b64url({ alg: 'none', typ: 'JWT' })}.${b64url(payload)}.`,
    'secret salah': (() => { const h = `${b64url({ alg: 'HS256', typ: 'JWT' })}.${b64url(payload)}`; return `${h}.${createHmac('sha256', 'secret-yang-salah-sekali-bukan-milik-server').update(h).digest('base64url')}` })(),
    'sampah': 'bukan.token.jwt',
  }
  for (const [name, t] of Object.entries(tokens)) {
    const f = S(17); f.jar.set('signify_session', t)
    eq((await f.call('GET', '/api/auth/me')).status, 401, name)
  }
})

// ===================================================================
section('D. Manajemen kunci dan proof of possession')
const keyA = await newKey(), keyB = await newKey()
await test('challenge: nonce acak 64 hex, berbeda tiap permintaan', async () => {
  const n1 = (await A.call('GET', '/api/public-keys/challenge')).json.nonce
  const n2 = (await A.call('GET', '/api/public-keys/challenge')).json.nonce
  ok(/^[0-9a-f]{64}$/.test(n1), 'format nonce'); ok(n1 !== n2, 'nonce harus unik')
})
await test('publish tanpa CSRF -> 403', async () => {
  const { nonce } = (await A.call('GET', '/api/public-keys/challenge')).json
  const r = await A.call('POST', '/api/public-keys', { publicKeySpki: keyA.spkiB64, label: 'x', nonce, signature: b64(new Uint8Array(64)) }, { csrf: false })
  status(r, 403)
})
await test('publish dengan bukti kepemilikan sah -> 201, Key ID sama dengan hitungan klien', async () => {
  const r = await publish(A, keyA, 'Laptop Alice'); status(r, 201)
  eq(r.json.keyId, keyA.keyId); eq(r.json.status, 'active'); eq(r.json.curve, 'P-256')
})
await test('nonce yang sama tidak bisa dipakai ulang (anti replay)', async () => {
  const { nonce } = (await B.call('GET', '/api/public-keys/challenge')).json
  const first = await publish(B, keyB, 'HP Bob', { nonce }); status(first, 201)
  const second = await publish(B, await newKey(), 'replay', { nonce }); status(second, 400)
})
await test('mencuri public key orang lain tanpa private key-nya ditolak', async () => {
  const r = await publish(B, keyA, 'curian', { signer: keyB }) // Bob mengklaim kunci Alice, ditandatangani kunci Bob
  status(r, 400); errIncludes(r, 'kepemilikan')
})
await test('publish kunci yang sama dua kali -> 409', async () => {
  const r = await publish(A, keyA, 'dobel'); status(r, 409)
})
await test('kunci selain P-256 dan SPKI rusak ditolak', async () => {
  const p384 = await newKey('P-384'); status(await publish(A, p384, 'p384'), 400)
  const { nonce } = (await A.call('GET', '/api/public-keys/challenge')).json
  const r = await A.call('POST', '/api/public-keys', { publicKeySpki: b64(enc('bukan-der')), label: 'x', nonce, signature: b64(new Uint8Array(64)) })
  status(r, 400)
})
await test('signature dengan panjang salah / nonce kedaluwarsa-palsu ditolak', async () => {
  const k = await newKey()
  const { nonce } = (await A.call('GET', '/api/public-keys/challenge')).json
  status(await A.call('POST', '/api/public-keys', { publicKeySpki: k.spkiB64, label: 'x', nonce, signature: b64(new Uint8Array(10)) }), 400)
  status(await publish(A, k, 'x', { nonce: 'f'.repeat(64) }), 400) // nonce yang tidak pernah dikeluarkan server
})
await test('daftar milik sendiri (scope=mine) terisolasi per pengguna', async () => {
  const a = (await A.call('GET', '/api/public-keys')).json, b = (await B.call('GET', '/api/public-keys')).json
  ok(a.keys.some((k) => k.keyId === keyA.keyId), 'Alice melihat kuncinya')
  ok(!b.keys.some((k) => k.keyId === keyA.keyId), 'Bob tidak boleh melihat kunci Alice di scope=mine')
})

section('E. Direktori publik kunci')
await test('direktori: pemilik terlihat, email tersamar, isMine benar', async () => {
  const r = await B.call('GET', '/api/public-keys?scope=all&q=Alice%20E2E'); status(r, 200)
  const k = r.json.keys.find((x) => x.keyId === keyA.keyId); ok(k, 'kunci Alice ada di direktori')
  eq(k.ownerName, 'Alice E2E'); eq(k.isMine, false); ok(k.ownerEmail === `${emailA[0]}***@example.test`, `email harus tersamar: ${k.ownerEmail}`)
  ok(!r.text.includes(emailA), 'email lengkap tidak boleh bocor')
})
await test('pencarian: awalan Key ID, filter status, karakter khusus dianggap teks', async () => {
  const byId = await B.call('GET', `/api/public-keys?scope=all&q=${keyA.keyId.slice(0, 10)}`)
  ok(byId.json.keys.some((k) => k.keyId === keyA.keyId), 'cari lewat awalan Key ID')
  const pct = await B.call('GET', '/api/public-keys?scope=all&q=%25'); status(pct, 200); eq(pct.json.total, 0, '"%" tidak boleh cocok dengan semua baris')
  const inj = await B.call('GET', `/api/public-keys?scope=all&q=${encodeURIComponent("' OR 1=1 --")}`); status(inj, 200); eq(inj.json.total, 0)
})
await test('parameter tidak valid -> 400', async () => {
  status(await A.call('GET', '/api/public-keys?scope=semua'), 400)
  status(await A.call('GET', '/api/public-keys?status=aneh'), 400)
})
await test('limit dibatasi maksimum 100', async () => {
  eq((await A.call('GET', '/api/public-keys?scope=all&limit=100000')).json.limit, 100)
})

// ===================================================================
section('F. Metadata dokumen (server memverifikasi signature atas hash)')
const docBytes = enc('Perjanjian kerja sama No. 001\n')
await test('metadata sah -> 201', async () => { status(await A.call('POST', '/api/documents/metadata', await docMeta(keyA, docBytes)), 201) })
await test('signature dipalsukan (1 digit r diubah) -> 400', async () => {
  const m = await docMeta(keyA, docBytes); m.r = (m.r[0] === 'a' ? 'b' : 'a') + m.r.slice(1)
  const r = await A.call('POST', '/api/documents/metadata', m); status(r, 400); errIncludes(r, 'Signature')
})
await test('hash yang diklaim tidak sesuai signature -> 400', async () => {
  status(await A.call('POST', '/api/documents/metadata', await docMeta(keyA, docBytes, { sha256: sha256hex(enc('dokumen lain')) })), 400)
})
await test('mencatat dengan kunci milik pengguna lain / belum dipublikasikan -> 400', async () => {
  const r = await B.call('POST', '/api/documents/metadata', await docMeta(keyA, docBytes)); status(r, 400); errIncludes(r, 'belum dipublikasikan')
  const unpub = await newKey()
  status(await A.call('POST', '/api/documents/metadata', await docMeta(unpub, docBytes)), 400)
})
await test('input tidak valid ditolak: nama berkas berpath, ukuran 0, mime & waktu salah', async () => {
  const base = await docMeta(keyA, docBytes)
  for (const over of [{ filename: '../etc/passwd' }, { filename: 'a\\b.pdf' }, { sizeBytes: 0 }, { mimeType: 'bukan mime' }, { signedAt: 'kemarin' }, { sha256: 'xyz' }]) {
    const r = await A.call('POST', '/api/documents/metadata', { ...base, ...over })
    ok(r.status === 400, `override ${JSON.stringify(over)} harus 400, didapat ${r.status}`)
  }
})

section('G. Laporan verifikasi')
const hA = sha256hex(docBytes), hOther = sha256hex(enc('x'))
const vr = (over) => ({ documentFilename: 'kontrak.pdf', computedHash: hA, claimedHash: hA, hashMatch: true, ecdsaValid: true, result: 'VALID', failureReason: null, keyId: keyA.keyId, ...over })
await test('VALID konsisten -> 201', async () => { status(await A.call('POST', '/api/verifications', vr({})), 201) })
await test('INVALID (hash berbeda) dan INVALID tanpa hash (signature rusak) -> 201', async () => {
  status(await A.call('POST', '/api/verifications', vr({ computedHash: hOther, hashMatch: false, ecdsaValid: false, result: 'INVALID', failureReason: 'HASH_MISMATCH' })), 201)
  status(await A.call('POST', '/api/verifications', { documentFilename: 'rusak.pdf', computedHash: null, claimedHash: null, hashMatch: null, ecdsaValid: null, result: 'INVALID', failureReason: 'MALFORMED_SIGNATURE', keyId: null }), 201)
})
await test('laporan tidak konsisten ditolak', async () => {
  for (const [name, over] of [
    ['VALID tapi hash tidak cocok', { hashMatch: false }], ['VALID tapi ECDSA gagal', { ecdsaValid: false }],
    ['INVALID tanpa alasan', { result: 'INVALID', failureReason: null }], ['alasan tak dikenal', { result: 'INVALID', failureReason: 'LAINNYA' }],
    ['hashMatch bertentangan dengan hash', { computedHash: hOther, hashMatch: true }], ['hasil tak dikenal', { result: 'MUNGKIN' }],
    ['hash bukan hex', { computedHash: 'abc' }],
  ]) {
    const r = await A.call('POST', '/api/verifications', vr(over)); ok(r.status === 400, `${name}: harus 400, didapat ${r.status}`)
  }
})

// ===================================================================
section('H. Dashboard dan riwayat aktivitas')
await test('klien hanya boleh melaporkan KEY_GENERATED', async () => {
  status(await A.call('POST', '/api/activities', { action: 'KEY_GENERATED' }), 201)
  for (const a of ['DOC_SIGNED', 'LOGIN', 'VERIFY_FAILED', 'APA_SAJA']) status(await A.call('POST', '/api/activities', { action: a }), 400)
})
await test('dashboard: angka sesuai tindakan yang dilakukan', async () => {
  const s = (await A.call('GET', '/api/dashboard')).json.stats
  eq(s.documentsSigned, 1, 'dokumen'); eq(s.verificationsValid, 1, 'valid'); eq(s.verificationsInvalid, 2, 'invalid')
  eq(s.documentsVerified, 3, 'diverifikasi'); eq(s.publicKeys, 1, 'kunci'); eq(s.activeKeys, 1, 'aktif')
  const sb = (await B.call('GET', '/api/dashboard')).json.stats
  eq(sb.documentsSigned, 0, 'Bob tidak melihat data Alice'); eq(sb.verificationsValid, 0)
})
await test('riwayat: mencakup semua jenis aktivitas, tanpa IP, terisolasi per pengguna', async () => {
  const r = await A.call('GET', '/api/activities?limit=100'); status(r, 200)
  const acts = new Set(r.json.activities.map((a) => a.action))
  for (const a of ['LOGIN', 'KEY_GENERATED', 'KEY_PUBLISHED', 'DOC_SIGNED', 'DOC_VERIFIED', 'VERIFY_FAILED']) ok(acts.has(a), `aktivitas ${a} harus tercatat`)
  ok(!/ip_?address|"ip"/i.test(r.text), 'alamat IP tidak boleh ikut dikembalikan')
  const rb = await B.call('GET', '/api/activities?limit=100')
  ok(!rb.json.activities.some((a) => a.refFilename === 'kontrak.pdf'), 'Bob tidak boleh melihat aktivitas Alice')
})
await test('filter riwayat: jenis, status, nama dokumen, rentang waktu, paginasi', async () => {
  const sg = (await A.call('GET', '/api/activities?action=DOC_SIGNED')).json
  ok(sg.total >= 1 && sg.activities.every((a) => a.action === 'DOC_SIGNED'), 'filter jenis')
  const failedOnly = (await A.call('GET', '/api/activities?status=FAILED')).json
  ok(failedOnly.activities.every((a) => a.status === 'FAILED') && failedOnly.total >= 1, 'filter status')
  ok((await A.call('GET', '/api/activities?q=KONTRAK')).json.total >= 1, 'filter nama tak peka kapital')
  eq((await A.call('GET', '/api/activities?q=tidak-ada-berkas-ini')).json.total, 0)
  const future = new Date(Date.now() + 86400000).toISOString(), past = new Date(Date.now() - 86400000).toISOString()
  eq((await A.call('GET', `/api/activities?from=${encodeURIComponent(future)}`)).json.total, 0, 'from di masa depan')
  ok((await A.call('GET', `/api/activities?from=${encodeURIComponent(past)}&to=${encodeURIComponent(future)}`)).json.total >= 1, 'rentang mencakup sekarang')
  const p1 = (await A.call('GET', '/api/activities?limit=2&page=1')).json
  eq(p1.activities.length, 2); eq(p1.limit, 2)
})
await test('filter riwayat tidak valid -> 400', async () => {
  for (const q of ['action=HACK', 'status=MUNGKIN', 'from=kemarin', 'to=besok']) status(await A.call('GET', `/api/activities?${q}`), 400, q)
})

// ===================================================================
section('I. Pencabutan kunci dan isolasi')
// Alice sudah memanggil endpoint kunci puluhan kali dalam beberapa detik; beri waktu limiter (2/detik) mengisi ulang.
await sleep(7000)
let keyRecordId
await test('pengguna lain tidak dapat mencabut kunci orang lain (404)', async () => {
  keyRecordId = (await A.call('GET', '/api/public-keys')).json.keys.find((k) => k.keyId === keyA.keyId).id
  status(await B.call('DELETE', `/api/public-keys/${keyRecordId}`), 404)
  eq((await A.call('GET', '/api/public-keys')).json.keys.find((k) => k.keyId === keyA.keyId).status, 'active', 'kunci tetap aktif')
})
await test('DELETE tanpa CSRF -> 403', async () => { status(await A.call('DELETE', `/api/public-keys/${keyRecordId}`, undefined, { csrf: false }), 403) })
await test('pemilik mencabut kunci -> revoked; mencabut lagi -> 409', async () => {
  const r = await A.call('DELETE', `/api/public-keys/${keyRecordId}`); status(r, 200); eq(r.json.status, 'revoked'); ok(r.json.revokedAt, 'revokedAt terisi')
  status(await A.call('DELETE', `/api/public-keys/${keyRecordId}`), 409)
})
await test('kunci yang dicabut tidak dapat dipakai mencatat dokumen baru, dan muncul pada filter dicabut', async () => {
  const r = await A.call('POST', '/api/documents/metadata', await docMeta(keyA, enc('dokumen baru'))); status(r, 400); errIncludes(r, 'dicabut')
  ok((await B.call('GET', '/api/public-keys?scope=all&status=revoked')).json.keys.some((k) => k.keyId === keyA.keyId), 'terlihat di direktori dengan status dicabut')
})

// ===================================================================
section('J. Siklus sesi')
await test('logout membatalkan token lama (token yang dicuri tidak berlaku lagi)', async () => {
  const stolen = S(18); stolen.jar.set('signify_session', A.jar.get('signify_session'))
  status(await stolen.call('GET', '/api/auth/me'), 200, 'sebelum logout')
  status(await A.call('POST', '/api/auth/logout'), 200)
  status(await stolen.call('GET', '/api/auth/me'), 401, 'token lama setelah logout')
  status(await A.call('GET', '/api/auth/me'), 401, 'cookie dihapus')
})
await test('logout tanpa sesi -> 401', async () => { status(await S(19).call('POST', '/api/auth/logout'), 401) })

section('K. Ketahanan input dan kebocoran')
await test('body JSON rusak dan body >1 MB ditolak dengan 4xx (bukan 500), tanpa membocorkan detail', async () => {
  const r1 = await B.call('POST', '/api/verifications', undefined, { rawBody: '{"bukan json' }); ok(r1.status === 400, `JSON rusak: ${r1.status}`)
  ok(!/panic|goroutine|\.go:\d+|pgx|sql/i.test(r1.text), 'tidak boleh membocorkan detail internal')
  const r2 = await B.call('POST', '/api/verifications', undefined, { rawBody: JSON.stringify({ documentFilename: 'x'.repeat(1_500_000) }) })
  ok(r2.status >= 400 && r2.status < 500, `body besar: ${r2.status}`)
})
await test('tidak ada private key (d / "PRIVATE KEY") di seluruh body yang dikirim ke server', async () => {
  ok(secrets.size >= 3, 'kunci uji tercatat')
  for (const body of sentBodies) {
    ok(!/PRIVATE KEY/.test(body), 'ditemukan teks PRIVATE KEY')
    for (const d of secrets) ok(!body.includes(d), 'ditemukan nilai private key d di body permintaan')
  }
  console.log(`      (${sentBodies.length} body permintaan diperiksa terhadap ${secrets.size} private key)`)
})

console.log(`\nHASIL: ${passed} lulus, ${failed} gagal`)
console.log(`Data uji: pengguna ${emailA} dan ${emailB} (hapus dengan scripts/e2e-cleanup.sql)`)
process.exit(failed ? 1 : 0)
