# Format signature terpisah SIGNIFY v1.0

```json
{
  "version": "1.0",
  "documentFilename": "kontrak.pdf",
  "hashAlgorithm": "SHA-256",
  "documentHash": "<hex 64>",
  "signatureAlgorithm": "ECDSA",
  "curve": "P-256",
  "signatureFormat": "IEEE-P1363",
  "signature": { "r": "<hex 64>", "s": "<hex 64>" },
  "timestamp": "2026-12-11T08:00:00.000Z",
  "signerPublicKey": { "kty": "EC", "crv": "P-256", "x": "...", "y": "..." },
  "keyId": "<hex SHA-256 dari SPKI DER>"
}
```

## Apa yang benar-benar ditandatangani
Hanya **byte dokumen asli**: `ECDSA-Sign(SHA-256(byte dokumen))`. Web Crypto meng-hash secara internal;
`documentHash` dihitung terpisah untuk ditampilkan dan dibandingkan.

## Yang TIDAK dilindungi tanda tangan
`documentFilename`, `timestamp`, dan `signerPublicKey` hanyalah informasi dari penandatangan.
- Mengganti nama berkas tidak membatalkan tanda tangan (hash tetap sama).
- `timestamp` bukan bukti waktu tepercaya.
- Kepercayaan terhadap kunci berasal dari public key yang dipilih verifier, bukan dari `signerPublicKey`.

## Pencatatan di server
Server menerima nama, ukuran, hash, `r`, `s`, dan `keyId`. Karena Web Crypto menandatangani SHA-256(dokumen),
server dapat memverifikasi `(r,s)` terhadap hash tersebut memakai public key terpublikasi milik pengguna
tanpa pernah memiliki dokumennya.
