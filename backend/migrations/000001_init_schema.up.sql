-- SIGNIFY: skema awal. Tidak ada kolom private key (by design).
CREATE EXTENSION IF NOT EXISTS citext;

-- Trigger umum untuk updated_at
CREATE OR REPLACE FUNCTION set_updated_at() RETURNS trigger AS $$
BEGIN
  NEW.updated_at = now();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- 1. users
CREATE TABLE users (
  id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email          CITEXT      NOT NULL,
  full_name      VARCHAR(120) NOT NULL,
  password_hash  TEXT        NOT NULL,              -- Argon2id (encoded)
  email_verified BOOLEAN     NOT NULL DEFAULT FALSE,
  token_version  INTEGER     NOT NULL DEFAULT 0,    -- naik saat logout/ganti password
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  deleted_at     TIMESTAMPTZ,
  CONSTRAINT users_email_len CHECK (char_length(email) BETWEEN 3 AND 254)
);
-- unik hanya untuk akun yang belum di-soft-delete
CREATE UNIQUE INDEX users_email_active_uk ON users (email) WHERE deleted_at IS NULL;
CREATE TRIGGER users_updated_at BEFORE UPDATE ON users
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 2. public_keys
CREATE TABLE public_keys (
  id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id          UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  key_id           CHAR(64)    NOT NULL,            -- SHA-256(SPKI DER), hex huruf kecil
  public_key_spki  TEXT        NOT NULL,            -- base64 DER SPKI
  public_key_jwk   JSONB       NOT NULL,            -- {kty,crv,x,y}
  algorithm        VARCHAR(16) NOT NULL DEFAULT 'ECDSA',
  curve            VARCHAR(16) NOT NULL DEFAULT 'P-256',
  label            VARCHAR(80) NOT NULL DEFAULT '',
  status           VARCHAR(10) NOT NULL DEFAULT 'active',
  published_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  revoked_at       TIMESTAMPTZ,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT public_keys_key_id_uk UNIQUE (key_id),
  CONSTRAINT public_keys_key_id_fmt CHECK (key_id ~ '^[0-9a-f]{64}$'),
  CONSTRAINT public_keys_alg_chk CHECK (algorithm = 'ECDSA'),
  CONSTRAINT public_keys_curve_chk CHECK (curve = 'P-256'),
  CONSTRAINT public_keys_status_chk CHECK (status IN ('active','revoked')),
  CONSTRAINT public_keys_revoked_chk CHECK ((status = 'revoked') = (revoked_at IS NOT NULL))
);
CREATE INDEX public_keys_user_idx   ON public_keys (user_id);
CREATE INDEX public_keys_status_idx ON public_keys (status);
CREATE TRIGGER public_keys_updated_at BEFORE UPDATE ON public_keys
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 2b. key_challenges: nonce sekali pakai untuk proof of possession saat publish
CREATE TABLE key_challenges (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id     UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  nonce       CHAR(64)    NOT NULL,                 -- 32 byte acak, hex
  expires_at  TIMESTAMPTZ NOT NULL,
  used_at     TIMESTAMPTZ,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT key_challenges_nonce_uk UNIQUE (nonce)
);
CREATE INDEX key_challenges_user_idx ON key_challenges (user_id, expires_at);

-- 3. signed_documents: hanya metadata, bukan isi dokumen
CREATE TABLE signed_documents (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id     UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  filename    VARCHAR(255) NOT NULL,
  mime_type   VARCHAR(127) NOT NULL DEFAULT 'application/octet-stream',
  size_bytes  BIGINT       NOT NULL CHECK (size_bytes >= 0),
  sha256_hex  CHAR(64)     NOT NULL CHECK (sha256_hex ~ '^[0-9a-f]{64}$'),
  created_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
  updated_at  TIMESTAMPTZ  NOT NULL DEFAULT now(),
  deleted_at  TIMESTAMPTZ
);
CREATE INDEX signed_documents_user_idx ON signed_documents (user_id, created_at DESC);
CREATE INDEX signed_documents_hash_idx ON signed_documents (sha256_hex);
CREATE TRIGGER signed_documents_updated_at BEFORE UPDATE ON signed_documents
  FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- 4. signatures: satu dokumen tercatat memiliki satu signature
CREATE TABLE signatures (
  id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  document_id       UUID        NOT NULL REFERENCES signed_documents(id) ON DELETE CASCADE,
  public_key_id     UUID        NOT NULL REFERENCES public_keys(id) ON DELETE RESTRICT,
  sig_algorithm     VARCHAR(32) NOT NULL DEFAULT 'ECDSA-SHA256',
  sig_format        VARCHAR(16) NOT NULL DEFAULT 'IEEE-P1363',
  r_hex             CHAR(64)    NOT NULL CHECK (r_hex ~ '^[0-9a-f]{64}$'),
  s_hex             CHAR(64)    NOT NULL CHECK (s_hex ~ '^[0-9a-f]{64}$'),
  claimed_signed_at TIMESTAMPTZ NOT NULL,           -- klaim klien, BUKAN waktu tepercaya
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT signatures_document_uk UNIQUE (document_id),
  CONSTRAINT signatures_format_chk CHECK (sig_format = 'IEEE-P1363')
);
CREATE INDEX signatures_key_idx ON signatures (public_key_id);

-- 5. verification_logs
CREATE TABLE verification_logs (
  id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id           UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  signature_id      UUID        REFERENCES signatures(id) ON DELETE SET NULL,
  public_key_id     UUID        REFERENCES public_keys(id) ON DELETE SET NULL,
  document_filename VARCHAR(255) NOT NULL,
  computed_hash_hex CHAR(64)    CHECK (computed_hash_hex ~ '^[0-9a-f]{64}$'),
  claimed_hash_hex  CHAR(64)    CHECK (claimed_hash_hex ~ '^[0-9a-f]{64}$'),
  hash_match        BOOLEAN,
  ecdsa_valid       BOOLEAN,
  result            VARCHAR(8)  NOT NULL CHECK (result IN ('VALID','INVALID')),
  failure_reason    VARCHAR(40),
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT verification_reason_chk CHECK (
    failure_reason IS NULL OR failure_reason IN (
      'HASH_MISMATCH','SIGNATURE_INVALID','KEY_MISMATCH',
      'MALFORMED_SIGNATURE','INVALID_PUBLIC_KEY','UNSUPPORTED_FORMAT')),
  CONSTRAINT verification_valid_consistency CHECK (
    result <> 'VALID' OR (hash_match IS TRUE AND ecdsa_valid IS TRUE AND failure_reason IS NULL))
);
CREATE INDEX verification_logs_user_idx ON verification_logs (user_id, created_at DESC);
CREATE INDEX verification_logs_result_idx ON verification_logs (result);

-- 6. activity_logs
CREATE TABLE activity_logs (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id       UUID        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  action        VARCHAR(30) NOT NULL,
  status        VARCHAR(10) NOT NULL DEFAULT 'SUCCESS',
  ref_filename  VARCHAR(255),
  meta          JSONB       NOT NULL DEFAULT '{}'::jsonb,   -- dilarang berisi private key / isi dokumen
  ip_address    INET,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT activity_action_chk CHECK (action IN
    ('KEY_GENERATED','KEY_PUBLISHED','KEY_REVOKED','DOC_SIGNED','DOC_VERIFIED','VERIFY_FAILED','LOGIN','LOGOUT')),
  CONSTRAINT activity_status_chk CHECK (status IN ('SUCCESS','FAILED'))
);
CREATE INDEX activity_logs_user_idx   ON activity_logs (user_id, created_at DESC);
CREATE INDEX activity_logs_action_idx ON activity_logs (user_id, action);
