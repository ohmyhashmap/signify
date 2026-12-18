import { createHash, createPrivateKey, createPublicKey, createVerify, sign as nodeSign, verify as nodeVerify } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { fromBase64, pemDecode, toHex, utf8 } from './encoding'
import {
  buildPublishMessage, exportPrivateJwk, exportPrivatePkcs8Pem, exportPublicJwk, exportPublicSpki,
  exportPublicSpkiPem, formatKeyId, generateKeyPair, keyIdFromSpki, parsePrivateKeyFile, sha256, sign, verify,
} from './ecdsa'

describe('SHA-256', () => {
  it('cocok dengan test vector NIST untuk "abc"', async () => {
    expect(toHex(await sha256(utf8('abc')))).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
  })
  it('perubahan 1 karakter mengubah hash secara drastis (avalanche)', async () => {
    const a = toHex(await sha256(utf8('Dokumen penting')))
    const b = toHex(await sha256(utf8('Dokumen pentinG')))
    const diff = [...a].filter((c, i) => c !== b[i]).length
    expect(a).not.toBe(b)
    expect(diff).toBeGreaterThan(40) // ~48 dari 64 digit hex berbeda secara statistik
  })
})

describe('Key ID', () => {
  it('sama dengan SHA-256 dari SPKI DER (dihitung ulang oleh OpenSSL/Node)', async () => {
    const { publicKey } = await generateKeyPair()
    const spki = await exportPublicSpki(publicKey)
    expect(await keyIdFromSpki(spki)).toBe(createHash('sha256').update(spki).digest('hex'))
  })
  it('format terbaca berkelompok 4', () => {
    expect(formatKeyId('abcdef0123')).toBe('abcd ef01 23')
  })
})

describe('Export & interoperabilitas dengan OpenSSL (Node crypto)', () => {
  it('PKCS#8 PEM dapat dibaca OpenSSL dan menghasilkan signature yang lolos di Web Crypto', async () => {
    const kp = await generateKeyPair()
    const pem = await exportPrivatePkcs8Pem(kp.privateKey)
    expect(pem.startsWith('-----BEGIN PRIVATE KEY-----\n')).toBe(true)
    const nodeKey = createPrivateKey(pem)
    expect(nodeKey.asymmetricKeyType).toBe('ec')
    expect(nodeKey.asymmetricKeyDetails?.namedCurve).toBe('prime256v1')

    const data = utf8('isi dokumen')
    const sigFromOpenSsl = nodeSign('sha256', data, { key: nodeKey, dsaEncoding: 'ieee-p1363' })
    expect(await verify(kp.publicKey, new Uint8Array(sigFromOpenSsl), data)).toBe(true)
  })

  it('signature Web Crypto lolos diverifikasi OpenSSL memakai SPKI PEM', async () => {
    const kp = await generateKeyPair()
    const data = utf8('isi dokumen')
    const sig = await sign(kp.privateKey, data)
    expect(sig.length).toBe(64)
    const pubPem = await exportPublicSpkiPem(kp.publicKey)
    expect(nodeVerify('sha256', data, { key: createPublicKey(pubPem), dsaEncoding: 'ieee-p1363' }, sig)).toBe(true)
    // juga lolos dengan jalur Verify API klasik (DER) setelah konversi, memastikan hash internal benar
    const v = createVerify('SHA256').update(data)
    expect(v.verify({ key: createPublicKey(pubPem), dsaEncoding: 'ieee-p1363' }, sig)).toBe(true)
  })

  it('JWK private & public konsisten dengan OpenSSL', async () => {
    const kp = await generateKeyPair()
    const priv = await exportPrivateJwk(kp.privateKey)
    const pub = await exportPublicJwk(kp.publicKey)
    expect(Object.keys(priv).sort()).toEqual(['crv', 'd', 'kty', 'x', 'y'])
    expect(Object.keys(pub).sort()).toEqual(['crv', 'kty', 'x', 'y'])
    const nodeJwk = createPrivateKey({ key: priv as never, format: 'jwk' }).export({ format: 'jwk' })
    expect(nodeJwk.x).toBe(pub.x)
    expect(nodeJwk.y).toBe(pub.y)
  })
})

describe('Muat private key dari berkas', () => {
  it('PEM: round-trip, kunci hasil non-extractable, tanda tangan valid terhadap public key asli', async () => {
    const kp = await generateKeyPair()
    const loaded = await parsePrivateKeyFile(await exportPrivatePkcs8Pem(kp.privateKey))
    expect(loaded.signingKey.extractable).toBe(false)
    await expect(crypto.subtle.exportKey('pkcs8', loaded.signingKey)).rejects.toThrow()
    const data = utf8('halo')
    expect(await verify(kp.publicKey, await sign(loaded.signingKey, data), data)).toBe(true)
    expect(toHex(await exportPublicSpki(loaded.publicKey))).toBe(toHex(await exportPublicSpki(kp.publicKey)))
  })

  it('JWK: round-trip', async () => {
    const kp = await generateKeyPair()
    const loaded = await parsePrivateKeyFile(JSON.stringify(await exportPrivateJwk(kp.privateKey)))
    const data = utf8('halo')
    expect(await verify(kp.publicKey, await sign(loaded.signingKey, data), data)).toBe(true)
  })

  it('menolak masukan yang salah dengan pesan jelas', async () => {
    const kp = await generateKeyPair()
    const pubPem = await exportPublicSpkiPem(kp.publicKey)
    for (const bad of ['', 'bukan kunci', '{', '{"kty":"RSA"}', pubPem, '-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----']) {
      await expect(parsePrivateKeyFile(bad)).rejects.toThrow()
    }
    const { d, ...publicOnly } = await exportPrivateJwk(kp.privateKey)
    void d
    await expect(parsePrivateKeyFile(JSON.stringify(publicOnly))).rejects.toThrow(/private key/)
  })

  it('menolak private key kurva lain (P-384)', async () => {
    const k = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, true, ['sign', 'verify'])
    const pem = `-----BEGIN PRIVATE KEY-----\n${Buffer.from(await crypto.subtle.exportKey('pkcs8', k.privateKey)).toString('base64')}\n-----END PRIVATE KEY-----`
    await expect(parsePrivateKeyFile(pem)).rejects.toThrow()
  })
})

describe('Sign / Verify', () => {
  it('valid; dokumen diubah 1 karakter -> ditolak; kunci lain -> ditolak; signature rusak -> ditolak', async () => {
    const a = await generateKeyPair()
    const b = await generateKeyPair()
    const doc = utf8('Perjanjian kerja sama.')
    const sig = await sign(a.privateKey, doc)

    expect(await verify(a.publicKey, sig, doc)).toBe(true)
    expect(await verify(a.publicKey, sig, utf8('Perjanjian kerja sama,'))).toBe(false)
    expect(await verify(b.publicKey, sig, doc)).toBe(false)
    const flipped = new Uint8Array(sig); flipped[5] ^= 1
    expect(await verify(a.publicKey, flipped, doc)).toBe(false)
    expect(await verify(a.publicKey, sig.slice(0, 63), doc)).toBe(false)
  })

  it('signature probabilistik: dua tanda tangan atas data sama berbeda namun keduanya valid', async () => {
    const kp = await generateKeyPair()
    const data = utf8('sama')
    const s1 = await sign(kp.privateKey, data)
    const s2 = await sign(kp.privateKey, data)
    expect(toHex(s1)).not.toBe(toHex(s2)) // nonce k acak per tanda tangan
    expect(await verify(kp.publicKey, s1, data)).toBe(true)
    expect(await verify(kp.publicKey, s2, data)).toBe(true)
  })

  it('pesan publish identik dengan format backend', () => {
    expect(new TextDecoder().decode(buildPublishMessage('n0nce', 'k3y'))).toBe('signify:publish:v1:n0nce:k3y')
  })
})

describe('PEM', () => {
  it('SPKI PEM dapat di-decode kembali ke DER yang sama', async () => {
    const { publicKey } = await generateKeyPair()
    const spki = await exportPublicSpki(publicKey)
    expect(toHex(pemDecode(await exportPublicSpkiPem(publicKey), 'PUBLIC KEY'))).toBe(toHex(spki))
    expect(fromBase64(Buffer.from(spki).toString('base64'))).toEqual(spki)
  })
})
