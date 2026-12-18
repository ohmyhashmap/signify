// Membuat testdata/pop_fixture.json memakai Web Crypto bawaan Node (>=20).
// Jalankan: node gen_fixture.mjs > pop_fixture.json
import { createHash } from 'node:crypto'
const { subtle } = globalThis.crypto
const b64 = (u8) => Buffer.from(u8).toString('base64')
const hex = (u8) => Buffer.from(u8).toString('hex')
const gen = (curve) => subtle.generateKey({ name: 'ECDSA', namedCurve: curve }, true, ['sign', 'verify'])

const A = await gen('P-256')
const B = await gen('P-256')
const C = await gen('P-384')

const spkiA = new Uint8Array(await subtle.exportKey('spki', A.publicKey))
const spkiB = new Uint8Array(await subtle.exportKey('spki', B.publicKey))
const spkiC = new Uint8Array(await subtle.exportKey('spki', C.publicKey))
const jwkA = await subtle.exportKey('jwk', A.publicKey)
const keyId = createHash('sha256').update(spkiA).digest('hex')
const nonce = hex(globalThis.crypto.getRandomValues(new Uint8Array(32)))
const msg = new TextEncoder().encode(`signify:publish:v1:${nonce}:${keyId}`)
const doc = new TextEncoder().encode('Isi dokumen uji SIGNIFY\n')
const docHash = createHash('sha256').update(doc).digest('hex')
const signDoc = async (k) => new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, k, doc))
const sign = async (k) => new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, k, msg))

console.log(JSON.stringify({
  nonce, keyId,
  spkiA: b64(spkiA), x: jwkA.x, y: jwkA.y,
  sigA: b64(await sign(A.privateKey)),   // tanda tangan sah
  sigB: b64(await sign(B.privateKey)),   // tanda tangan kunci LAIN atas pesan yang sama
  spkiB: b64(spkiB),
  spkiP384: b64(spkiC),
  docHash,
  docSigA: b64(await signDoc(A.privateKey)),
  docSigB: b64(await signDoc(B.privateKey)),
}, null, 2))
