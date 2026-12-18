import { createPinia } from 'pinia'
import { createSSRApp } from 'vue'
import { renderToString } from 'vue/server-renderer'
import { describe, expect, it } from 'vitest'
import CryptoInspector from './CryptoInspector.vue'
import { exportPrivateJwk, generateKeyPair, keyIdOfPublicKey } from '@/utils/crypto/ecdsa'
import { utf8 } from '@/utils/crypto/encoding'
import { signDocument } from '@/utils/crypto/signing'
import { verifyDocument } from '@/utils/crypto/verification'
import { fromSignatureFile, fromSigning, fromVerification, type InspectorData } from '@/utils/inspector'
import { parseSignatureFile } from '@/utils/crypto/signatureFile'

const render = (data: InspectorData) => renderToString(createSSRApp(CryptoInspector, { data }).use(createPinia()))
/** Teks yang tampak oleh pengguna (tanpa tag), karena hash dirender per karakter untuk penyorotan. */
const visible = (html: string) => html.replace(/<[^>]+>/g, '').replace(/&amp;/g, '&').replace(/\s+/g, ' ')

async function scenario() {
  const kp = await generateKeyPair()
  const bytes = utf8('Dokumen uji render')
  const res = await signDocument({ bytes, filename: 'a.txt', signingKey: kp.privateKey, publicKey: kp.publicKey })
  const keyId = await keyIdOfPublicKey(kp.publicKey)
  const key = { source: 'uploaded' as const, key: kp.publicKey, keyId }
  return { kp, bytes, res, key }
}

describe('render CryptoInspector', () => {
  it('SIGNED: menampilkan semua komponen wajib', async () => {
    const { res } = await scenario()
    const html = visible(await render(fromSigning(res, 'a.txt', 18)))
    for (const t of ['Cryptography Inspector', 'DITANDATANGANI', 'a.txt', res.hashHex, res.hashBase64, res.rHex, res.sHex,
      res.file.signerPublicKey.x, 'NIST P-256', 'ECDSA', 'SHA-256', 'IEEE P1363', res.file.timestamp, 'bukan bukti waktu tepercaya']) {
      expect(html, t).toContain(t)
    }
    expect(html).toContain('Private key (d)')
    expect(html).toContain('Nonce k')
  })

  it('VALID: hash identik, tanpa sorotan perbedaan', async () => {
    const { bytes, res, key } = await scenario()
    const raw = await render(fromVerification(await verifyDocument({ bytes, filename: 'a.txt', signatureText: res.json, publicKey: key }), 'a.txt', 18))
    const html = visible(raw)
    expect(html).toContain('Status verifikasi: VALID')
    expect(html).toContain('Identik dengan hash pada berkas signature')
    expect(html).not.toMatch(/dari 64 digit hex berbeda/)
    expect(raw).not.toContain('bg-red-100') // tidak ada digit yang disorot
  })

  it('INVALID: menyorot digit yang berbeda dan menampilkan jumlahnya', async () => {
    const { res, key } = await scenario()
    const raw = await render(fromVerification(await verifyDocument({ bytes: utf8('Dokumen uji renderX'), filename: 'a.txt', signatureText: res.json, publicKey: key }), 'a.txt', 19))
    expect(raw).toContain('bg-red-100')
    expect(visible(raw)).toContain('TIDAK VALID')
    expect(visible(raw)).toMatch(/\d+ dari 64 digit hex berbeda/)
  })

  it('signature rusak: tetap dirender aman tanpa r/s/Q', async () => {
    const { bytes, key } = await scenario()
    const html = await render(fromVerification(await verifyDocument({ bytes, filename: 'a.txt', signatureText: '{', publicKey: key }), 'a.txt', 18))
    expect(html).toContain('TIDAK VALID')
    expect(html).not.toContain('Tanda tangan (r, s)')
    expect(html).not.toContain('Public key Q')
  })

  it('NOT_VERIFIED (hanya berkas signature)', async () => {
    const { res } = await scenario()
    const html = await render(fromSignatureFile(parseSignatureFile(res.json)))
    expect(html).toContain('BELUM DIVERIFIKASI')
    expect(html).toContain('klaim dari berkas signature')
  })

  it('tidak pernah merender nilai private key', async () => {
    const { kp, res, bytes, key } = await scenario()
    const d = (await exportPrivateJwk(kp.privateKey)).d as string
    const htmls = await Promise.all([
      render(fromSigning(res, 'a.txt', 18)),
      verifyDocument({ bytes, filename: 'a.txt', signatureText: res.json, publicKey: key }).then((r) => render(fromVerification(r, 'a.txt', 18))),
    ])
    for (const h of htmls) expect(visible(h)).not.toContain(d)
  })
})
