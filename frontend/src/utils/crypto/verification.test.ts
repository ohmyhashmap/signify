import { describe, expect, it } from 'vitest'
import {
  exportPublicJwk, exportPublicSpkiPem, exportPrivateJwk, generateKeyPair, keyIdOfPublicKey, parsePublicKeyFile,
} from './ecdsa'
import { utf8 } from './encoding'
import { signDocument } from './signing'
import { hexDiffCount, verifyDocument, type KeyInput, type VerificationReport } from './verification'

const ORIGINAL = 'Perjanjian kerja sama No. 001'

async function setup(content = ORIGINAL, filename = 'kontrak.txt') {
  const kp = await generateKeyPair()
  const bytes = utf8(content)
  const res = await signDocument({ bytes, filename, signingKey: kp.privateKey, publicKey: kp.publicKey })
  const keyId = await keyIdOfPublicKey(kp.publicKey)
  const key: KeyInput = { source: 'uploaded', key: kp.publicKey, keyId }
  return { kp, bytes, res, keyId, key }
}
const run = (s: Awaited<ReturnType<typeof setup>>, over: Partial<{ bytes: Uint8Array<ArrayBuffer>; filename: string; signatureText: string; publicKey: KeyInput }> = {}) =>
  verifyDocument({ bytes: s.bytes, filename: 'kontrak.txt', signatureText: s.res.json, publicKey: s.key, ...over })

describe('TIGA SKENARIO WAJIB', () => {
  it('Skenario 1 (Normal): dokumen asli + signature benar + public key sesuai -> VALID', async () => {
    const s = await setup()
    const r = await run(s)
    expect(r.result).toBe('VALID')
    expect(r.hashMatch).toBe(true)
    expect(r.ecdsaValid).toBe(true)
    expect(r.keyIdMatch).toBe(true)
    expect(r.failureReason).toBeNull()
    expect(r.headline).toBe('VALID: Dokumen asli & utuh')
    expect(r.computedHash).toBe(r.claimedHash)
  })

  it('Skenario 2 (Tampered): ubah 1 karakter -> hash berubah drastis, ECDSA gagal, INVALID', async () => {
    const s = await setup()
    const r = await run(s, { bytes: utf8('Perjanjian kerja sama No. 002') })
    expect(r.result).toBe('INVALID')
    expect(r.failureReason).toBe('HASH_MISMATCH')
    expect(r.hashMatch).toBe(false)
    expect(r.ecdsaValid).toBe(false)
    expect(r.computedHash).not.toBe(r.claimedHash)
    expect(hexDiffCount(r.computedHash, r.claimedHash!)).toBeGreaterThan(40) // avalanche effect
    expect(r.details.join(' ')).toMatch(/dari 64 digit hex berbeda/)
  })

  it('Skenario 2b: tambah 1 spasi saja juga terdeteksi', async () => {
    const s = await setup()
    const r = await run(s, { bytes: utf8(ORIGINAL + ' ') })
    expect(r.result).toBe('INVALID')
    expect(r.failureReason).toBe('HASH_MISMATCH')
  })

  it('Skenario 3a (Wrong key): dokumen asli + signature asli + public key milik pengguna lain -> INVALID', async () => {
    const s = await setup()
    const other = await generateKeyPair()
    const r = await run(s, { publicKey: { source: 'uploaded', key: other.publicKey, keyId: await keyIdOfPublicKey(other.publicKey) } })
    expect(r.result).toBe('INVALID')
    expect(r.hashMatch).toBe(true) // dokumen utuh,
    expect(r.ecdsaValid).toBe(false) // tetapi bukan kunci penandatangan
    expect(r.keyIdMatch).toBe(false)
    expect(r.failureReason).toBe('KEY_MISMATCH')
  })

  it('Skenario 3b (Wrong signature): dokumen B diverifikasi dengan signature dokumen A -> INVALID', async () => {
    const s = await setup()
    const docB = utf8('Dokumen lain yang sama sekali berbeda')
    const r = await run(s, { bytes: docB })
    expect(r.result).toBe('INVALID')
    expect(r.failureReason).toBe('HASH_MISMATCH')
    expect(r.ecdsaValid).toBe(false)
  })
})

describe('Pengujian tambahan', () => {
  it('file yang sama dengan nama berbeda -> tetap VALID, dengan catatan nama berbeda', async () => {
    const s = await setup()
    const r = await run(s, { filename: 'nama-lain.txt' })
    expect(r.result).toBe('VALID')
    expect(r.warnings.join(' ')).toMatch(/tidak ikut ditandatangani/)
  })

  it('file kosong -> INVALID (hash e3b0c442...) disertai peringatan', async () => {
    const s = await setup()
    const r = await run(s, { bytes: new Uint8Array(0) })
    expect(r.result).toBe('INVALID')
    expect(r.computedHash).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')
    expect(r.warnings.join(' ')).toMatch(/kosong/)
  })

  it('file rusak (1 byte dibalik pada dokumen biner) -> INVALID', async () => {
    const kp = await generateKeyPair()
    const bin = new Uint8Array(4096)
    crypto.getRandomValues(bin)
    const res = await signDocument({ bytes: bin, filename: 'a.pdf', signingKey: kp.privateKey, publicKey: kp.publicKey })
    const damaged = new Uint8Array(bin); damaged[2048] ^= 0x01
    const keyId = await keyIdOfPublicKey(kp.publicKey)
    const r = await verifyDocument({ bytes: damaged, filename: 'a.pdf', signatureText: res.json, publicKey: { source: 'uploaded', key: kp.publicKey, keyId } })
    expect(r.result).toBe('INVALID')
    expect(r.failureReason).toBe('HASH_MISMATCH')
  })

  it('signature JSON tidak valid -> INVALID MALFORMED_SIGNATURE (hash dokumen tetap dihitung)', async () => {
    const s = await setup()
    for (const bad of ['', '{', 'bukan json', '[]', '{"version":"1.0"}']) {
      const r = await run(s, { signatureText: bad })
      expect(r.result).toBe('INVALID')
      expect(r.failureReason).toBe('MALFORMED_SIGNATURE')
      expect(r.computedHash).toHaveLength(64)
      expect(r.ecdsaValid).toBeNull()
    }
  })

  it('format signature salah (DER / kurva / hash / versi lain) -> INVALID UNSUPPORTED_FORMAT', async () => {
    const s = await setup()
    const mut = (fn: (o: Record<string, unknown>) => void) => { const o = JSON.parse(s.res.json) as Record<string, unknown>; fn(o); return JSON.stringify(o) }
    for (const text of [
      mut((o) => { o.signatureFormat = 'DER' }), mut((o) => { o.curve = 'secp256k1' }),
      mut((o) => { o.hashAlgorithm = 'SHA-1' }), mut((o) => { o.version = '2.0' }),
    ]) {
      const r = await run(s, { signatureText: text })
      expect(r.failureReason).toBe('UNSUPPORTED_FORMAT')
    }
  })

  it('nilai r/s diubah atau nol -> INVALID SIGNATURE_INVALID tanpa melempar error', async () => {
    const s = await setup()
    const o = JSON.parse(s.res.json) as { signature: { r: string; s: string } }
    const zero = '0'.repeat(64)
    const swapped = JSON.stringify({ ...o, signature: { r: o.signature.s, s: o.signature.r } })
    const zeroed = JSON.stringify({ ...o, signature: { r: zero, s: zero } })
    for (const text of [swapped, zeroed]) {
      const r = await run(s, { signatureText: text })
      expect(r.result).toBe('INVALID')
      expect(r.failureReason).toBe('SIGNATURE_INVALID')
      expect(r.hashMatch).toBe(true)
    }
  })

  it('hash di berkas signature diubah padahal dokumen utuh -> INVALID (berkas signature dimodifikasi)', async () => {
    const s = await setup()
    const o = JSON.parse(s.res.json) as { documentHash: string }
    const text = JSON.stringify({ ...o, documentHash: 'a'.repeat(64) })
    const r = await run(s, { signatureText: text })
    expect(r.result).toBe('INVALID')
    expect(r.ecdsaValid).toBe(true) // tanda tangan memang cocok dengan dokumen,
    expect(r.hashMatch).toBe(false) // tetapi hash yang tertulis dipalsukan
    expect(r.headline).toMatch(/signature telah dimodifikasi/)
  })

  it('Key ID di berkas signature diubah -> INVALID KEY_MISMATCH walau ECDSA lolos', async () => {
    const s = await setup()
    const o = JSON.parse(s.res.json) as { keyId: string }
    const r = await run(s, { signatureText: JSON.stringify({ ...o, keyId: 'b'.repeat(64) }) })
    expect(r.result).toBe('INVALID')
    expect(r.ecdsaValid).toBe(true)
    expect(r.keyIdMatch).toBe(false)
    expect(r.failureReason).toBe('KEY_MISMATCH')
  })

  it('public key dicabut -> tetap VALID secara matematis tetapi diberi peringatan', async () => {
    const s = await setup()
    const r = await run(s, { publicKey: { ...(s.key as { source: 'uploaded'; key: CryptoKey; keyId: string }), revoked: true } })
    expect(r.result).toBe('VALID')
    expect(r.warnings.join(' ')).toMatch(/DICABUT/)
  })

  it('PEMALSUAN dengan kunci tertanam: dokumen palsu + kunci penyerang tampak VALID, tetapi diberi label identitas belum dipastikan', async () => {
    const attacker = await generateKeyPair()
    const forged = utf8('Saya, Alice, setuju membayar Rp1 miliar.')
    const res = await signDocument({ bytes: forged, filename: 'surat.txt', signingKey: attacker.privateKey, publicKey: attacker.publicKey })
    const r = await verifyDocument({ bytes: forged, filename: 'surat.txt', signatureText: res.json, publicKey: { source: 'embedded' } })
    expect(r.ecdsaValid).toBe(true)
    expect(r.identityConfirmed).toBe(false)
    expect(r.headline).toMatch(/identitas penandatangan belum dipastikan/)
    // Dengan public key ASLI Alice (jalur yang benar), pemalsuan itu ditolak:
    const alice = await generateKeyPair()
    const aliceKey: KeyInput = { source: 'uploaded', key: alice.publicKey, keyId: await keyIdOfPublicKey(alice.publicKey) }
    const r2 = await verifyDocument({ bytes: forged, filename: 'surat.txt', signatureText: res.json, publicKey: aliceKey })
    expect(r2.result).toBe('INVALID')
  })

  it('kunci tertanam yang valid + dokumen asli -> VALID bersyarat', async () => {
    const s = await setup()
    const r = await run(s, { publicKey: { source: 'embedded' } })
    expect(r.ecdsaValid).toBe(true)
    expect(r.keyIdMatch).toBe(true)
    expect(r.identityConfirmed).toBe(false)
  })

  it('dokumen besar (25 MB) diverifikasi benar dan perubahan 1 byte terdeteksi', async () => {
    const kp = await generateKeyPair()
    const big = new Uint8Array(25 * 1024 * 1024)
    for (let off = 0; off < big.length; off += 65536) crypto.getRandomValues(big.subarray(off, off + 65536))
    const res = await signDocument({ bytes: big, filename: 'besar.pdf', signingKey: kp.privateKey, publicKey: kp.publicKey })
    const keyId = await keyIdOfPublicKey(kp.publicKey)
    const key: KeyInput = { source: 'uploaded', key: kp.publicKey, keyId }
    expect((await verifyDocument({ bytes: big, filename: 'besar.pdf', signatureText: res.json, publicKey: key })).result).toBe('VALID')
    big[big.length - 1] ^= 1
    expect((await verifyDocument({ bytes: big, filename: 'besar.pdf', signatureText: res.json, publicKey: key })).result).toBe('INVALID')
  }, 60_000)
})

describe('sumber kunci direktori', () => {
  it('VALID tetapi membawa catatan identitas dari direktori', async () => {
    const s = await setup()
    const note = 'Terdaftar atas nama "Bob" (email belum terverifikasi).'
    const r = await run(s, { publicKey: { source: 'directory', key: s.kp.publicKey, keyId: s.keyId, note } })
    expect(r.result).toBe('VALID')
    expect(r.keySource).toBe('directory')
    expect(r.warnings).toContain(note)
  })
  it('kunci direktori yang dicabut diberi peringatan, dan kunci direktori yang salah tetap INVALID', async () => {
    const s = await setup()
    const other = await generateKeyPair()
    const revoked = await run(s, { publicKey: { source: 'directory', key: s.kp.publicKey, keyId: s.keyId, revoked: true } })
    expect(revoked.warnings.join(' ')).toMatch(/DICABUT/)
    const wrong = await run(s, { publicKey: { source: 'directory', key: other.publicKey, keyId: await keyIdOfPublicKey(other.publicKey) } })
    expect(wrong.result).toBe('INVALID')
  })
})

describe('parsePublicKeyFile', () => {
  it('menerima SPKI PEM dan JWK publik yang menghasilkan Key ID sama', async () => {
    const kp = await generateKeyPair()
    const id = await keyIdOfPublicKey(kp.publicKey)
    expect(await keyIdOfPublicKey(await parsePublicKeyFile(await exportPublicSpkiPem(kp.publicKey)))).toBe(id)
    expect(await keyIdOfPublicKey(await parsePublicKeyFile(JSON.stringify(await exportPublicJwk(kp.publicKey))))).toBe(id)
  })

  it('menolak private key, sampah, JWK kurva lain, dan PEM terpotong', async () => {
    const kp = await generateKeyPair()
    const privJwk = JSON.stringify(await exportPrivateJwk(kp.privateKey))
    const pem = await exportPublicSpkiPem(kp.publicKey)
    for (const bad of [
      privJwk, '-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----', '', 'bukan kunci', '{', '{"kty":"RSA"}',
      JSON.stringify({ kty: 'EC', crv: 'P-384', x: 'a', y: 'b' }), pem.slice(0, 80),
    ]) {
      await expect(parsePublicKeyFile(bad)).rejects.toThrow()
    }
  })
})

describe('laporan konsisten dengan aturan database', () => {
  const rules = (r: VerificationReport) => {
    if (r.result === 'VALID') return r.hashMatch === true && r.ecdsaValid === true && r.failureReason === null
    return r.failureReason !== null
  }
  it('setiap hasil memenuhi constraint verification_logs', async () => {
    const s = await setup()
    const other = await generateKeyPair()
    const cases = await Promise.all([
      run(s), run(s, { bytes: utf8('x') }), run(s, { signatureText: '{' }),
      run(s, { publicKey: { source: 'uploaded', key: other.publicKey, keyId: await keyIdOfPublicKey(other.publicKey) } }),
    ])
    for (const r of cases) expect(rules(r)).toBe(true)
  })
})
