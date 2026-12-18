/**
 * ECDSA P-256 + SHA-256 memakai Web Crypto API (tanpa algoritma buatan sendiri).
 * Seluruh nonce `k` dibangkitkan internal oleh implementasi browser (CSPRNG).
 * Private key TIDAK PERNAH dikirim ke server dan tidak ditulis ke storage mana pun.
 */
import { KeyFormatError, fromBase64, pemDecode, pemEncode, toBase64, toHex, utf8 } from './encoding'

export const CURVE = 'P-256'
const KEY_ALGO = { name: 'ECDSA', namedCurve: CURVE } as const
// Web Crypto meng-hash pesan secara internal; JANGAN memberi digest ke sign() (akan ter-hash dua kali).
const SIGN_ALGO = { name: 'ECDSA', hash: 'SHA-256' } as const

export interface GeneratedKeyPair {
  privateKey: CryptoKey // extractable: hanya agar bisa diunduh pengguna
  publicKey: CryptoKey
}

export async function generateKeyPair(): Promise<GeneratedKeyPair> {
  return crypto.subtle.generateKey(KEY_ALGO, true, ['sign', 'verify']) as Promise<GeneratedKeyPair>
}

// ---------- Export ----------
export async function exportPrivatePkcs8Pem(privateKey: CryptoKey): Promise<string> {
  return pemEncode('PRIVATE KEY', new Uint8Array(await crypto.subtle.exportKey('pkcs8', privateKey)))
}

export async function exportPrivateJwk(privateKey: CryptoKey): Promise<JsonWebKey> {
  const { kty, crv, x, y, d } = await crypto.subtle.exportKey('jwk', privateKey)
  return { kty, crv, x, y, d } // buang field tambahan (key_ops, ext) agar portabel
}

export async function exportPublicSpki(publicKey: CryptoKey): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.exportKey('spki', publicKey))
}

export async function exportPublicSpkiPem(publicKey: CryptoKey): Promise<string> {
  return pemEncode('PUBLIC KEY', await exportPublicSpki(publicKey))
}

export async function exportPublicJwk(publicKey: CryptoKey): Promise<JsonWebKey> {
  const { kty, crv, x, y } = await crypto.subtle.exportKey('jwk', publicKey)
  return { kty, crv, x, y }
}

// ---------- Key ID ----------
export async function sha256(data: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', data))
}

/** Key ID = hex SHA-256 dari SPKI DER (identik dengan perhitungan di backend). */
export async function keyIdFromSpki(spki: Uint8Array<ArrayBuffer>): Promise<string> {
  return toHex(await sha256(spki))
}

/** Tampilan terbaca: kelompok 4 karakter. */
export const formatKeyId = (id: string): string => id.match(/.{1,4}/g)?.join(' ') ?? id

// ---------- Import ----------
export interface LoadedPrivateKey {
  signingKey: CryptoKey // non-extractable, hanya untuk sign
  publicKey: CryptoKey
}

async function importPublicJwk(x: string, y: string): Promise<CryptoKey> {
  return crypto.subtle.importKey('jwk', { kty: 'EC', crv: CURVE, x, y }, KEY_ALGO, true, ['verify'])
}

/** Memuat private key dari berkas PKCS#8 PEM atau JWK; hasilnya non-extractable. */
export async function parsePrivateKeyFile(text: string): Promise<LoadedPrivateKey> {
  const input = text.trim()
  try {
    if (input.startsWith('{')) {
      const jwk = JSON.parse(input) as JsonWebKey
      if (jwk.kty !== 'EC' || jwk.crv !== CURVE || !jwk.d || !jwk.x || !jwk.y) {
        throw new KeyFormatError('JWK bukan private key EC P-256')
      }
      const signingKey = await crypto.subtle.importKey(
        'jwk',
        { kty: 'EC', crv: CURVE, x: jwk.x, y: jwk.y, d: jwk.d },
        KEY_ALGO,
        false,
        ['sign'],
      )
      return { signingKey, publicKey: await importPublicJwk(jwk.x, jwk.y) }
    }

    if (input.includes('BEGIN ENCRYPTED PRIVATE KEY') || input.includes('BEGIN EC PRIVATE KEY')) {
      throw new KeyFormatError('Hanya format PKCS#8 tanpa enkripsi ("BEGIN PRIVATE KEY") atau JWK yang didukung')
    }
    const der = pemDecode(input, 'PRIVATE KEY')
    // Impor sementara (extractable) hanya untuk membaca koordinat publik x,y; objek ini tidak disimpan.
    const probe = await crypto.subtle.importKey('pkcs8', der, KEY_ALGO, true, ['sign'])
    const { x, y } = await crypto.subtle.exportKey('jwk', probe)
    if (!x || !y) throw new KeyFormatError('Gagal membaca public key dari private key')
    const signingKey = await crypto.subtle.importKey('pkcs8', der, KEY_ALGO, false, ['sign'])
    return { signingKey, publicKey: await importPublicJwk(x, y) }
  } catch (e) {
    if (e instanceof KeyFormatError) throw e
    throw new KeyFormatError('Berkas bukan private key ECDSA P-256 yang valid')
  }
}

export async function importPublicKeyFromJwk(jwk: JsonWebKey): Promise<CryptoKey> {
  if (jwk.kty !== 'EC' || jwk.crv !== CURVE || !jwk.x || !jwk.y) {
    throw new KeyFormatError('Public key bukan EC P-256')
  }
  try {
    return await importPublicJwk(jwk.x, jwk.y)
  } catch {
    throw new KeyFormatError('Public key bukan ECDSA P-256 yang valid')
  }
}

export async function importPublicKeyFromSpki(spki: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  try {
    return await crypto.subtle.importKey('spki', spki, KEY_ALGO, true, ['verify'])
  } catch {
    throw new KeyFormatError('Public key bukan ECDSA P-256 yang valid')
  }
}

/** Key ID dari sebuah public key (hex SHA-256 dari SPKI DER). */
export async function keyIdOfPublicKey(publicKey: CryptoKey): Promise<string> {
  return keyIdFromSpki(await exportPublicSpki(publicKey))
}

/** Memuat public key dari berkas SPKI PEM ("BEGIN PUBLIC KEY") atau JWK publik. Menolak private key. */
export async function parsePublicKeyFile(text: string): Promise<CryptoKey> {
  const input = text.trim()
  if (input.includes('PRIVATE KEY')) {
    throw new KeyFormatError('Berkas ini adalah private key. Unggah public key ("BEGIN PUBLIC KEY") atau JWK publik.')
  }
  if (input.startsWith('{')) {
    let jwk: JsonWebKey
    try {
      jwk = JSON.parse(input) as JsonWebKey
    } catch {
      throw new KeyFormatError('JWK bukan JSON yang valid')
    }
    if (jwk.d) throw new KeyFormatError('JWK ini berisi private key (d). Unggah JWK publik saja.')
    return importPublicKeyFromJwk(jwk)
  }
  return importPublicKeyFromSpki(pemDecode(input, 'PUBLIC KEY'))
}

// ---------- Sign / Verify ----------
/** Mengembalikan signature IEEE P1363: 64 byte = r(32) ‖ s(32). */
export async function sign(signingKey: CryptoKey, data: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const sig = new Uint8Array(await crypto.subtle.sign(SIGN_ALGO, signingKey, data))
  if (sig.length !== 64) throw new Error('Panjang signature tidak terduga')
  return sig
}

export async function verify(
  publicKey: CryptoKey,
  signature: Uint8Array<ArrayBuffer>,
  data: Uint8Array<ArrayBuffer>,
): Promise<boolean> {
  if (signature.length !== 64) return false
  return crypto.subtle.verify(SIGN_ALGO, publicKey, signature, data)
}

/** Pesan bukti-kepemilikan; HARUS identik dengan cryptoverify.PublishMessage di backend. */
export function buildPublishMessage(nonce: string, keyId: string): Uint8Array<ArrayBuffer> {
  return utf8(`signify:publish:v1:${nonce}:${keyId}`)
}

export { toBase64, fromBase64 }
