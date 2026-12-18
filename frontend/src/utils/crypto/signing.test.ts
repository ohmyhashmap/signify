import { createHash, createPublicKey, verify as nodeVerify } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { checkDocumentFile, DocumentError, extensionOf, magicWarning, MAX_DOCUMENT_BYTES, mimeForName } from '../documents'
import { generateKeyPair, importPublicKeyFromJwk, exportPublicSpkiPem, verify } from './ecdsa'
import { toHex, utf8 } from './encoding'
import { parseSignatureFile, rsToSignature, SignatureFileError, type SignatureFile } from './signatureFile'
import { signDocument } from './signing'

const doc = (s: string) => utf8(s)

async function signed(content = 'Perjanjian kerja sama No. 001', filename = 'kontrak.txt') {
  const kp = await generateKeyPair()
  const bytes = doc(content)
  const res = await signDocument({ bytes, filename, signingKey: kp.privateKey, publicKey: kp.publicKey })
  return { kp, bytes, res }
}

describe('signDocument', () => {
  it('hash di JSON sama dengan SHA-256 dari OpenSSL, dan signature lolos di OpenSSL atas BYTE ASLI', async () => {
    const { kp, bytes, res } = await signed()
    expect(res.file.documentHash).toBe(createHash('sha256').update(bytes).digest('hex'))
    const pub = createPublicKey(await exportPublicSpkiPem(kp.publicKey))
    const sig = rsToSignature(res.file.signature.r, res.file.signature.s)
    // OpenSSL menghitung SHA-256 sendiri dari byte dokumen: membuktikan tidak ada double-hash.
    expect(nodeVerify('sha256', bytes, { key: pub, dsaEncoding: 'ieee-p1363' }, sig)).toBe(true)
  })

  it('berkas JSON dapat di-parse ulang dan diverifikasi memakai public key dari JWK di dalamnya', async () => {
    const { bytes, res } = await signed()
    const parsed = parseSignatureFile(res.json)
    const pub = await importPublicKeyFromJwk(parsed.signerPublicKey)
    expect(await verify(pub, rsToSignature(parsed.signature.r, parsed.signature.s), bytes)).toBe(true)
    expect(res.selfCheckPassed).toBe(true)
  })

  it('Skenario 2: dokumen diubah 1 karakter -> hash berubah drastis & verifikasi gagal', async () => {
    const { kp, bytes, res } = await signed('Perjanjian kerja sama No. 001')
    const tampered = doc('Perjanjian kerja sama No. 002')
    const newHash = toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', tampered)))
    const diff = [...newHash].filter((c, i) => c !== res.file.documentHash[i]).length
    expect(newHash).not.toBe(res.file.documentHash)
    expect(diff).toBeGreaterThan(40)
    expect(await verify(kp.publicKey, rsToSignature(res.rHex, res.sHex), tampered)).toBe(false)
    expect(await verify(kp.publicKey, rsToSignature(res.rHex, res.sHex), bytes)).toBe(true)
  })

  it('Skenario 3: public key pengguna lain menolak signature', async () => {
    const { bytes, res } = await signed()
    const other = await generateKeyPair()
    expect(await verify(other.publicKey, rsToSignature(res.rHex, res.sHex), bytes)).toBe(false)
  })

  it('berkas yang sama dengan nama berbeda: hash sama; nama TIDAK tertandatangani (hanya informasi)', async () => {
    const kp = await generateKeyPair()
    const bytes = doc('isi sama')
    const a = await signDocument({ bytes, filename: 'a.txt', signingKey: kp.privateKey, publicKey: kp.publicKey })
    const b = await signDocument({ bytes, filename: 'b.txt', signingKey: kp.privateKey, publicKey: kp.publicKey })
    expect(a.hashHex).toBe(b.hashHex)
    expect(await verify(kp.publicKey, rsToSignature(a.rHex, a.sHex), bytes)).toBe(true)
    // JSON dengan nama diganti tetap valid secara matematis: memang bukan bagian dari yang ditandatangani.
    const renamed = { ...a.file, documentFilename: 'palsu.txt' }
    expect(await verify(kp.publicKey, rsToSignature(renamed.signature.r, renamed.signature.s), bytes)).toBe(true)
  })

  it('menolak berkas kosong', async () => {
    const kp = await generateKeyPair()
    await expect(signDocument({ bytes: new Uint8Array(0), filename: 'x.txt', signingKey: kp.privateKey, publicKey: kp.publicKey }))
      .rejects.toBeInstanceOf(DocumentError)
  })

  it('self-check menangkap pasangan kunci yang tidak cocok', async () => {
    const a = await generateKeyPair()
    const b = await generateKeyPair()
    await expect(signDocument({ bytes: doc('x'), filename: 'x.txt', signingKey: a.privateKey, publicKey: b.publicKey }))
      .rejects.toThrow(/tidak berpasangan/)
  })

  it('dokumen besar (25 MB) dapat ditandatangani dan diverifikasi', async () => {
    const kp = await generateKeyPair()
    const big = new Uint8Array(25 * 1024 * 1024)
    for (let off = 0; off < big.length; off += 65536) crypto.getRandomValues(big.subarray(off, off + 65536))
    const res = await signDocument({ bytes: big, filename: 'besar.pdf', signingKey: kp.privateKey, publicKey: kp.publicKey })
    expect(res.file.documentHash).toBe(createHash('sha256').update(big).digest('hex'))
    expect(await verify(kp.publicKey, rsToSignature(res.rHex, res.sHex), big)).toBe(true)
  }, 30_000)
})

describe('parseSignatureFile menolak masukan salah dengan kode spesifik', () => {
  const good = async (): Promise<SignatureFile> => JSON.parse((await signed()).res.json) as SignatureFile
  const code = (text: string) => {
    try { parseSignatureFile(text) } catch (e) { return e instanceof SignatureFileError ? e.code : 'LAIN' }
    return 'LOLOS'
  }
  const mutate = async (fn: (f: Record<string, unknown>) => void) => {
    const f = (await good()) as unknown as Record<string, unknown>
    fn(f)
    return JSON.stringify(f)
  }

  it('JSON rusak / bukan objek / terlalu besar', () => {
    expect(code('{')).toBe('INVALID_JSON')
    expect(code('')).toBe('INVALID_JSON')
    expect(code('[]')).toBe('INVALID_STRUCTURE')
    expect(code('"teks"')).toBe('INVALID_STRUCTURE')
    expect(code('x'.repeat(30_000))).toBe('INVALID_STRUCTURE')
  })
  it('field hilang / versi / algoritma', async () => {
    expect(code(await mutate((f) => { delete f.signature }))).toBe('INVALID_STRUCTURE')
    expect(code(await mutate((f) => { f.version = '9.9' }))).toBe('UNSUPPORTED_VERSION')
    expect(code(await mutate((f) => { f.curve = 'P-384' }))).toBe('UNSUPPORTED_ALGORITHM')
    expect(code(await mutate((f) => { f.hashAlgorithm = 'SHA-1' }))).toBe('UNSUPPORTED_ALGORITHM')
    expect(code(await mutate((f) => { f.signatureFormat = 'DER' }))).toBe('UNSUPPORTED_ALGORITHM')
  })
  it('nilai tidak valid', async () => {
    expect(code(await mutate((f) => { f.documentHash = 'abc' }))).toBe('INVALID_VALUE')
    expect(code(await mutate((f) => { f.documentHash = (f.documentHash as string).toUpperCase() }))).toBe('INVALID_VALUE')
    expect(code(await mutate((f) => { (f.signature as { r: string }).r = '00' }))).toBe('INVALID_VALUE')
    expect(code(await mutate((f) => { f.timestamp = 'kemarin' }))).toBe('INVALID_VALUE')
    expect(code(await mutate((f) => { (f.signerPublicKey as { x: string }).x = '***' }))).toBe('INVALID_VALUE')
    expect(code(await mutate((f) => { f.signerPublicKey = { kty: 'RSA' } }))).toBe('INVALID_STRUCTURE')
  })
  it('berkas valid lolos', async () => {
    expect(code((await signed()).res.json)).toBe('LOLOS')
  })
})

describe('validasi berkas dokumen', () => {
  it('format yang didukung (tidak peka huruf besar/kecil)', () => {
    for (const n of ['a.pdf', 'A.PDF', 'b.docx', 'c.txt', 'd.png', 'e.jpg', 'f.JPEG']) {
      expect(() => checkDocumentFile({ name: n, size: 10 })).not.toThrow()
    }
    expect(mimeForName('x.JPG')).toBe('image/jpeg')
  })
  it('menolak format lain, tanpa ekstensi, kosong, dan terlalu besar', () => {
    expect(() => checkDocumentFile({ name: 'virus.exe', size: 10 })).toThrow(/tidak didukung/)
    expect(() => checkDocumentFile({ name: 'README', size: 10 })).toThrow(/tidak didukung/)
    expect(() => checkDocumentFile({ name: '.pdf', size: 10 })).toThrow(/tidak didukung/)
    expect(() => checkDocumentFile({ name: 'a.pdf', size: 0 })).toThrow(/kosong/)
    expect(() => checkDocumentFile({ name: 'a.pdf', size: MAX_DOCUMENT_BYTES + 1 })).toThrow(/terlalu besar/)
    expect(extensionOf('arsip.tar.gz')).toBe('gz')
  })
  it('peringatan lunak untuk isi yang tidak sesuai ekstensi (berkas rusak)', () => {
    const pdf = new TextEncoder().encode('%PDF-1.7\n...')
    const png = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0])
    expect(magicWarning('a.pdf', pdf)).toBeNull()
    expect(magicWarning('a.pdf', new TextEncoder().encode('bukan pdf'))).toMatch(/PDF/)
    expect(magicWarning('a.png', png)).toBeNull()
    expect(magicWarning('a.png', pdf)).toMatch(/PNG/)
    expect(magicWarning('a.jpg', new Uint8Array([0xff, 0xd8, 0xff, 0xe0]))).toBeNull()
    expect(magicWarning('a.docx', new Uint8Array([0x50, 0x4b, 0x03, 0x04]))).toBeNull()
    expect(magicWarning('a.docx', pdf)).toMatch(/DOCX/)
    expect(magicWarning('a.txt', new Uint8Array([65, 0, 66]))).toMatch(/biner/)
  })
})
