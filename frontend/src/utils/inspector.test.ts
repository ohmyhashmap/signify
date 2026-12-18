import { createPublicKey } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { exportPrivateJwk, exportPublicSpki, generateKeyPair, keyIdOfPublicKey } from './crypto/ecdsa'
import { toHex, utf8 } from './crypto/encoding'
import { parseSignatureFile } from './crypto/signatureFile'
import { signDocument } from './crypto/signing'
import { verifyDocument } from './crypto/verification'
import { base64UrlToBytes, fromSignatureFile, fromSigning, fromVerification, uncompressedPointHex } from './inspector'

async function fixture() {
  const kp = await generateKeyPair()
  const bytes = utf8('Isi dokumen untuk inspeksi')
  const res = await signDocument({ bytes, filename: 'a.txt', signingKey: kp.privateKey, publicKey: kp.publicKey })
  const keyId = await keyIdOfPublicKey(kp.publicKey)
  return { kp, bytes, res, keyId }
}

describe('titik public key Q', () => {
  it('04‖X‖Y sama dengan bagian akhir SPKI DER yang dibaca OpenSSL', async () => {
    const { kp, res } = await fixture()
    const q = uncompressedPointHex(res.file.signerPublicKey.x, res.file.signerPublicKey.y)!
    expect(q).toHaveLength(130) // 65 byte
    expect(q.startsWith('04')).toBe(true)
    const spki = toHex(await exportPublicSpki(kp.publicKey))
    expect(spki.endsWith(q)).toBe(true)
    // dan OpenSSL membaca titik yang sama
    const der = createPublicKey({ key: Buffer.from(spki, 'hex'), format: 'der', type: 'spki' }).export({ format: 'der', type: 'spki' })
    expect(Buffer.from(der).toString('hex').endsWith(q)).toBe(true)
  })
  it('menolak koordinat dengan panjang salah atau bukan base64url', () => {
    expect(uncompressedPointHex('AAAA', 'AAAA')).toBeNull()
    expect(uncompressedPointHex('***', '***')).toBeNull()
    expect(base64UrlToBytes('AQID')).toEqual(new Uint8Array([1, 2, 3]))
  })
})

describe('pembentuk data Inspector', () => {
  it('fromSigning: hash, r, s, Q, Key ID, timestamp, status SIGNED', async () => {
    const { res, keyId } = await fixture()
    const d = fromSigning(res, 'a.txt', 26)
    expect(d.hashHex).toBe(res.hashHex)
    expect(d.hashBase64).toBe(res.hashBase64)
    expect(d.rHex).toBe(res.rHex)
    expect(d.sHex).toBe(res.sHex)
    expect(d.keyId).toBe(keyId)
    expect(d.qPointHex).toHaveLength(130)
    expect(d.timestamp).toBe(res.file.timestamp)
    expect(d.status).toBe('SIGNED')
    expect(d.hashSource).toBe('computed')
    expect(d.curve).toMatch(/P-256/)
  })

  it('fromVerification VALID dan INVALID membawa hash terhitung & hash klaim untuk dibandingkan', async () => {
    const { kp, bytes, res, keyId } = await fixture()
    const key = { source: 'uploaded' as const, key: kp.publicKey, keyId }
    const ok = await verifyDocument({ bytes, filename: 'a.txt', signatureText: res.json, publicKey: key })
    const bad = await verifyDocument({ bytes: utf8('Isi dokumen untuk inspeksiX'), filename: 'a.txt', signatureText: res.json, publicKey: key })
    const dOk = fromVerification(ok, 'a.txt', 26)
    const dBad = fromVerification(bad, 'a.txt', 27)
    expect(dOk.status).toBe('VALID')
    expect(dOk.hashHex).toBe(dOk.claimedHashHex)
    expect(dBad.status).toBe('INVALID')
    expect(dBad.hashHex).not.toBe(dBad.claimedHashHex)
    expect(dBad.statusText).toMatch(/TIDAK VALID/)
  })

  it('fromVerification untuk signature rusak tetap aman (tanpa r/s/Q)', async () => {
    const { kp, bytes, keyId } = await fixture()
    const r = await verifyDocument({ bytes, filename: 'a.txt', signatureText: '{', publicKey: { source: 'uploaded', key: kp.publicKey, keyId } })
    const d = fromVerification(r, 'a.txt', 26)
    expect(d.status).toBe('INVALID')
    expect(d.rHex).toBeNull()
    expect(d.qPointHex).toBeNull()
    expect(d.hashHex).toHaveLength(64)
  })

  it('fromSignatureFile: tanpa dokumen, dengan dokumen cocok, dengan dokumen berbeda', async () => {
    const { res } = await fixture()
    const file = parseSignatureFile(res.json)
    const solo = fromSignatureFile(file)
    expect(solo.status).toBe('NOT_VERIFIED')
    expect(solo.hashSource).toBe('signature')
    const same = fromSignatureFile(file, { documentName: 'a.txt', documentSize: 5, computedHash: res.hashHex })
    expect(same.hashSource).toBe('computed')
    expect(same.statusText).toMatch(/cocok/)
    const diff = fromSignatureFile(file, { documentName: 'b.txt', documentSize: 5, computedHash: 'f'.repeat(64) })
    expect(diff.statusText).toMatch(/BERBEDA/)
    expect(diff.status).toBe('NOT_VERIFIED') // tanpa public key, ECDSA belum diverifikasi
  })
})

describe('Private key TIDAK PERNAH muncul di data Inspector', () => {
  it('nilai d, nonce, dan kata private tidak ada di data signing maupun verifikasi', async () => {
    const { kp, bytes, res, keyId } = await fixture()
    const priv = await exportPrivateJwk(kp.privateKey)
    const r = await verifyDocument({ bytes, filename: 'a.txt', signatureText: res.json, publicKey: { source: 'uploaded', key: kp.publicKey, keyId } })
    for (const data of [fromSigning(res, 'a.txt', 26), fromVerification(r, 'a.txt', 26), fromSignatureFile(parseSignatureFile(res.json))]) {
      const blob = JSON.stringify(data)
      expect(blob).not.toContain(priv.d as string)
      expect(blob.toLowerCase()).not.toContain('private')
      expect(Object.keys(data)).not.toContain('d')
    }
    expect(res.json).not.toContain(priv.d as string) // berkas signature juga bersih
  })
})
