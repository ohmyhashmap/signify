# Dokumentasi pengujian SIGNIFY

Seluruh skenario dijalankan oleh kode sungguhan (Web Crypto + verifikasi ECDSA), bukan status yang ditulis manual.
Jalankan: `cd frontend && npm test` (otomatis) dan ikuti langkah manual di bawah (untuk screenshot laporan).

## Tiga skenario wajib

| # | Skenario | Input | Hasil yang diharapkan | Tes otomatis (`verification.test.ts`) |
|---|---|---|---|---|
| 1 | Normal | Dokumen asli, signature benar, public key sesuai | **VALID** (hash cocok, ECDSA lulus, Key ID sesuai) | "Skenario 1 (Normal)" |
| 2 | Tampered | Dokumen diubah 1 karakter / 1 spasi, signature asli, key sesuai | **INVALID**: hash berbeda (>40 dari 64 digit hex, efek avalanche), ECDSA gagal | "Skenario 2", "Skenario 2b" |
| 3a | Wrong public key | Dokumen asli, signature asli, public key pengguna lain | **INVALID** (KEY_MISMATCH): hash cocok tetapi ECDSA gagal | "Skenario 3a" |
| 3b | Wrong signature | Dokumen B + signature milik dokumen A | **INVALID** (HASH_MISMATCH) | "Skenario 3b" |

## Pengujian tambahan

| Kasus | Hasil | Tes otomatis |
|---|---|---|
| File kosong | INVALID + peringatan; hash `e3b0c442…b855` | "file kosong" |
| File rusak (1 byte dibalik) | INVALID (HASH_MISMATCH) | "file rusak" |
| Signature JSON tidak valid | INVALID (MALFORMED_SIGNATURE) | "signature JSON tidak valid" |
| Format signature salah (DER, secp256k1, SHA-1, versi lain) | INVALID (UNSUPPORTED_FORMAT) | "format signature salah" |
| r/s ditukar atau nol | INVALID (SIGNATURE_INVALID), tanpa error | "nilai r/s diubah atau nol" |
| Hash di berkas signature dipalsukan (dokumen utuh) | INVALID: berkas signature dimodifikasi | "hash di berkas signature diubah" |
| Key ID di berkas signature diubah | INVALID (KEY_MISMATCH) | "Key ID di berkas signature diubah" |
| Public key tidak valid (private key, JWK kurva lain, PEM terpotong, sampah) | Ditolak dengan pesan jelas | `parsePublicKeyFile` |
| Berkas sama, nama berbeda | VALID + catatan nama berbeda | "file yang sama dengan nama berbeda" |
| Public key dicabut | VALID matematis + peringatan DICABUT | "public key dicabut" |
| Pemalsuan dengan kunci tertanam | Tampak valid tetapi berlabel "identitas belum dipastikan"; ditolak dengan kunci asli | "PEMALSUAN dengan kunci tertanam" |
| Dokumen besar (25 MB) | VALID; perubahan 1 byte terdeteksi | "dokumen besar" |

## Interoperabilitas dan kebenaran kripto
- SHA-256 cocok dengan test vector NIST (`"abc"`) dan dengan OpenSSL pada dokumen acak.
- Signature Web Crypto diverifikasi OpenSSL atas byte dokumen asli (membuktikan tidak ada double-hash).
- PEM PKCS#8 / SPKI dan JWK dapat dibaca OpenSSL; Key ID identik di browser dan di Go.
- Signature Web Crypto diverifikasi kode Go (`internal/cryptoverify`), pada level pesan dan level digest.

## Cryptography Inspector
| Kasus | Hasil | Tes otomatis |
|---|---|---|
| Titik Q (04‖x‖y) | Identik dengan titik di SPKI DER yang dibaca OpenSSL | `inspector.test.ts` |
| Semua komponen wajib tampil (nama, ukuran, SHA-256 hex/Base64, r, s, Q, kurva, algoritma, timestamp, status) | Ada pada render | `CryptoInspector.test.ts` |
| Hash berbeda | Digit berbeda disorot + jumlahnya | `CryptoInspector.test.ts` |
| Signature rusak | Tetap dirender aman tanpa r/s/Q | `CryptoInspector.test.ts` |
| Private key (d) tidak pernah muncul | Tidak ada di data Inspector, HTML render, maupun berkas signature | `inspector.test.ts`, `CryptoInspector.test.ts` |

## Integrasi (Dashboard, Directory, History)
| Kasus | Hasil | Pengujian |
|---|---|---|
| Statistik dashboard (dokumen soft-delete tidak dihitung; data pengguna lain tidak bocor) | Angka sesuai | SQL pada PostgreSQL; `views.test.ts` |
| Pencarian direktori: nama (tak peka kapital), label, awalan Key ID, status, cakupan | Hasil sesuai | SQL; `views.test.ts` |
| Karakter `%` dan `_` pada pencarian dianggap teks biasa | Tidak mencocokkan semua baris | SQL + `textutil_test.go` |
| Pemilik akun yang sudah dihapus | Kuncinya tidak muncul di direktori | SQL |
| Email pemilik di direktori | Selalu tersamar, berlabel belum terverifikasi | `textutil_test.go`, `views.test.ts` |
| Filter riwayat: jenis, status, nama dokumen, rentang tanggal (akhir eksklusif) | Hasil sesuai | SQL; `views.test.ts`; `activity.test.ts` |
| Debounce pencarian | 3 ketikan beruntun = 1 request | `views.test.ts` |
| Keadaan loading / kosong / error + coba lagi | Tampil benar pada ketiga halaman | `views.test.ts` |
| Verifikasi dengan kunci dari direktori | VALID + catatan identitas; kunci salah tetap INVALID | `verification.test.ts` |
| Verifikasi tanpa login | Opsi direktori nonaktif, tidak memanggil API | `views.test.ts` |
| Semua halaman dirender tanpa peringatan Vue | Lolos | `views.test.ts` (smoke) |

## End-to-end terhadap server sungguhan (`scripts/e2e.mjs`)
49 pemeriksaan terhadap server Go + PostgreSQL: infrastruktur dan header, autentikasi (termasuk anti enumerasi, rate limit, JWT palsu),
manajemen kunci dengan proof of possession (anti replay, pencurian kunci, kurva salah), direktori, metadata dokumen (signature palsu ditolak server),
laporan verifikasi, dashboard, riwayat dan filter, pencabutan, isolasi antar pengguna, siklus sesi, ketahanan input, dan pemeriksaan kebocoran private key.
Hasil lengkap: `evidence/e2e-result.txt`. Pemetaan ke persyaratan: `security-checklist.md`.

## Lembar bukti untuk laporan 5 halaman (screenshot yang perlu diambil)
1. Skenario 1 (VALID, hijau) di halaman Verify.
2. Skenario 2 (INVALID, hash berbeda tersorot) di halaman Verify.
3. Skenario 3a dan 3b (INVALID) di halaman Verify.
4. Tab Network DevTools: `POST /api/public-keys` dan `POST /api/documents/metadata` (tanpa private key).
5. Inspector (VALID) dengan kartu "Alur ECDSA".
6. Keluaran `go test ./...`, `npm test`, dan `node scripts/e2e.mjs`.
7. `docs/testing/evidence/db-evidence.txt` (hash Argon2id, tidak ada kolom private key).
8. Dashboard dan direktori dengan peringatan identitas.

## Batasan yang perlu dinyatakan di laporan
- Nama berkas, timestamp, dan `signerPublicKey` di berkas signature **tidak** ikut ditandatangani.
- Timestamp bukan bukti waktu tepercaya.
- Event "Generate Key" dilaporkan browser (kunci dibuat di sisi klien); hanya event itu yang boleh dilaporkan klien.
- Forgot Password tidak diimplementasikan karena belum ada mekanisme email yang aman (sesuai ketentuan proyek).
- Email pengguna belum diverifikasi; direktori mengaitkan kunci dengan akun, bukan identitas dunia nyata.
- Riwayat verifikasi di server adalah laporan dari browser; server tidak memiliki dokumen sehingga tidak dapat memeriksa ulang.
- VALID membuktikan kepemilikan private key, bukan identitas dunia nyata; itu bergantung pada kepercayaan terhadap public key.
