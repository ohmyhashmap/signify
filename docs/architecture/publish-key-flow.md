# Alur publikasi public key (proof of possession)

```mermaid
sequenceDiagram
  actor U as Pengguna
  participant B as Browser (Web Crypto)
  participant S as Backend Go
  U->>B: Generate key pair / muat private key
  B->>S: GET /api/public-keys/challenge
  S-->>B: nonce acak 32 byte (berlaku 5 menit, sekali pakai)
  B->>B: sign("signify:publish:v1:<nonce>:<keyId>") dengan private key
  B->>S: POST /api/public-keys {SPKI, label, nonce, signature r‖s}
  S->>S: parse SPKI (P-256, kanonik), hitung Key ID, bakar nonce
  S->>S: verifikasi ECDSA atas pesan yang sama
  S-->>B: 201 (kunci tersimpan) / 400 (bukti tidak valid)
```

Yang dikirim ke server: public key dan signature atas nonce. Private key tidak pernah dikirim.
Key ID dan JWK dihitung ulang server dari byte SPKI, bukan dipercaya dari klien.
Bukti ini hanya menunjukkan pengunggah memegang private key; tidak membuktikan identitas dunia nyata pemilik.
