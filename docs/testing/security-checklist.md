# Pemetaan persyaratan keamanan ke bukti pengujian

Bukti otomatis berasal dari `scripts/e2e.mjs` (49 pemeriksaan terhadap server Go + PostgreSQL sungguhan),
`go test ./...`, `npm test` (89 tes), serta berkas di `docs/testing/evidence/`.

## Aturan keamanan mutlak (Bagian 4)

| # | Persyaratan | Bukti |
|---|---|---|
| 1 | Private key tidak dikirim ke backend | E2E K: 67 body permintaan diperiksa terhadap 6 private key (nilai `d` dan teks `PRIVATE KEY`), tidak ada yang bocor. Screenshot tab Network `POST /api/public-keys` dan `/documents/metadata`. |
| 2 | Private key tidak disimpan di database | `evidence/db-evidence.txt` bagian 2 dan 3: 0 kolom bernama private/secret; `public_keys` hanya berisi data publik. |
| 3 | Signing berlangsung di browser | `signing.ts` memakai `crypto.subtle.sign`; backend tidak memiliki endpoint yang menerima private key atau dokumen. Server hanya menerima metadata (E2E F). |
| 4 | Verifikasi dapat dilakukan di browser | `verification.test.ts` (tiga skenario wajib + kasus tambahan); halaman `/verify` tanpa login (`views.test.ts`). |
| 5 | Dokumen tidak wajib diunggah | API tidak memiliki endpoint unggah dokumen; body dibatasi 1 MB (E2E K: body 1,5 MB ditolak 4xx). |
| 6 | Public key dapat dipublikasikan | E2E D dan E (publikasi dengan proof of possession, direktori). |
| 7 | CSPRNG dari Web Crypto | Kunci dan nonce `k` dibuat `crypto.subtle`; nonce server memakai `crypto/rand` (`evidence/code-scan.txt`). |
| 8 | Tanpa `Math.random()` untuk kriptografi | `evidence/code-scan.txt`: tidak ada pemakaian `Math.random` di kode aplikasi. |
| 9 | Private key tidak ditampilkan atau dicatat ke log | `inspector.test.ts`, `CryptoInspector.test.ts` (tidak muncul di Inspector); log server: 0 baris `PRIVATE KEY`. |
| 10 | Token autentikasi tidak disimpan tidak aman | Cookie sesi `HttpOnly` + `SameSite=Lax` (E2E B); tidak ada `localStorage`/`sessionStorage` di kode aplikasi (`code-scan.txt`; dua baris yang tampil hanyalah komentar). |

## Standar keamanan (Bagian 11)

| Persyaratan | Bukti |
|---|---|
| Password hashing | Argon2id m=64 MiB, t=3, p=2 (`db-evidence.txt` bagian 1); `security_test.go` |
| Input validation | E2E B, D, F, G, H (email, nama, password, nama berkas, ukuran, MIME, waktu, hash hex, laporan tidak konsisten) |
| SQL injection | Seluruh query memakai placeholder (80 placeholder, 0 `Sprintf`); E2E: injeksi pada login dan pencarian direktori tidak menyebabkan 500 dan tidak mengembalikan baris tambahan |
| CORS | E2E A: origin asing tidak mendapat `Access-Control-Allow-Origin`; origin sah mendapat ACAO + credentials |
| Authentication middleware | E2E A: 10 endpoint terproteksi menjawab 401 tanpa sesi |
| Authorization | E2E D, I: pengguna lain tidak dapat mencabut (404), mencuri (400), atau melihat data pengguna lain |
| CSRF | E2E B, D, I: permintaan mengubah data tanpa token → 403 |
| Rate limiting | E2E B: brute-force login → 429; E2E I mengenai 429 pada endpoint kunci saat dibanjiri |
| Secure HTTP headers | E2E A: `nosniff`, `X-Frame-Options: DENY`, `no-store`, CSP; HSTS aktif pada `APP_ENV=production` |
| Sesi dan pencabutan token | E2E C dan J: JWT `alg=none`, secret salah, dan sampah ditolak; token yang dicuri tidak berlaku setelah logout (`token_version` naik) |
| Anti enumerasi akun | E2E B: balasan login untuk email terdaftar dan tidak terdaftar identik |
| Anti replay | E2E D: nonce publikasi sekali pakai (8 terpakai di `db-evidence.txt` bagian 7) |
| Tidak membocorkan info sensitif | E2E K: JSON rusak dan body besar → 4xx tanpa jejak stack/SQL; log server: 0 panic, 0 error internal; tidak ada respons 5xx |
| Environment variables | `config.Load` menolak `JWT_SECRET` < 32 karakter dan `DATABASE_URL` kosong |
| Timestamp tidak diklaim tepercaya | Dinyatakan di UI Inspector, Sign, Verify, dan `docs/architecture/signature-format.md` |
| HTTPS | Diaktifkan pada deployment (Phase 12) |

## Risiko yang diketahui dan tidak diatasi
- Email belum diverifikasi: direktori mengaitkan kunci dengan akun, bukan identitas dunia nyata.
- Rate limiter berada di memori satu proses dan membaca IP langsung; di balik reverse proxy (Render) perlu mengatur trusted proxy agar IP klien benar (Phase 12).
- Riwayat verifikasi di server adalah laporan dari browser dan tidak dapat diperiksa ulang karena server tidak memiliki dokumen.
- Private key yang diunduh tidak dienkripsi; keamanannya bergantung pada pengguna.
