# SIGNIFY — Digital Document Signature & Verification (SHA-256 + ECDSA P-256)

Status: **Phase 11 (Testing)**. Private key dan isi dokumen tidak pernah dikirim ke server.

## Prasyarat
Go ≥ 1.26, Node ≥ 22, Docker Desktop, [golang-migrate](https://github.com/golang-migrate/migrate).

## 1. Database
```bat
copy .env.example .env          :: ubah DB_PASSWORD (huruf & angka)
docker compose up -d db         :: PostgreSQL di localhost:5433
migrate -path backend/migrations -database "postgres://signify:<DB_PASSWORD>@localhost:5433/signify?sslmode=disable" up
```

## 2. Backend (port 8080)
```bat
cd backend
copy .env.example .env          :: isi PASSWORD pada DATABASE_URL dan JWT_SECRET
node -e "console.log(require('crypto').randomBytes(48).toString('base64url'))"   :: untuk membuat JWT_SECRET
go mod tidy
go test ./...                   :: hashing password, token, dan verifikasi ECDSA (lintas-implementasi dgn Web Crypto)
go run ./cmd/server
```

## 3. Frontend (port 5173)
```bat
cd frontend
npm install
npm test                        :: uji kripto (interop OpenSSL, test vector SHA-256)
npm run dev
```
Buka http://localhost:5173 — halaman **Status Sistem** harus menampilkan backend `ok` dan database `up`.

## Struktur
`frontend/` (Vue 3 + Vite + Tailwind) · `backend/` (Go + Gin) · `backend/migrations/` · `docs/`

## Pengujian
```bat
scripts\run-all-tests.bat      :: go test + npm test + E2E (backend harus berjalan di :8080)
```
Dokumentasi: `docs/testing/` (test-cases, security-checklist, evidence). Data uji E2E dapat dihapus dengan `scripts/e2e-cleanup.sql`.
