# ERD SIGNIFY (final, Phase 3)

Perubahan dari rancangan Phase 1: ditambah `users.token_version` (invalidasi token saat logout)
dan tabel `key_challenges` (nonce proof-of-possession saat publikasi public key).
Tidak ada kolom private key di tabel mana pun.

```mermaid
erDiagram
  users ||--o{ public_keys : memiliki
  users ||--o{ key_challenges : "meminta"
  users ||--o{ signed_documents : menandatangani
  users ||--o{ verification_logs : memverifikasi
  users ||--o{ activity_logs : melakukan
  public_keys ||--o{ signatures : "dipakai pada"
  signed_documents ||--|| signatures : memiliki
  signatures ||--o{ verification_logs : "dicatat di"
  public_keys ||--o{ verification_logs : "dipakai verifikasi"
```

Detail kolom: lihat `backend/migrations/000001_init_schema.up.sql`.

## Menjalankan migration
```bash
cp .env.example .env            # lalu ubah DB_PASSWORD
docker compose up -d db
# instal golang-migrate: https://github.com/golang-migrate/migrate
migrate -path backend/migrations \
  -database "postgres://signify:<DB_PASSWORD>@localhost:5432/signify?sslmode=disable" up
```
