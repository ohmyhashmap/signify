package repositories

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"signify/backend/internal/models"
	"signify/backend/internal/textutil"
)

var (
	ErrKeyExists      = errors.New("public key sudah dipublikasikan")
	ErrAlreadyRevoked = errors.New("public key sudah dicabut")
)

type PublicKeyRepository struct{ db *pgxpool.Pool }

func NewPublicKeyRepository(db *pgxpool.Pool) *PublicKeyRepository {
	return &PublicKeyRepository{db: db}
}

const keyCols = `id::text, user_id::text, key_id, public_key_spki, algorithm, curve, label, status, published_at, revoked_at`

func scanKey(row pgx.Row) (*models.PublicKey, error) {
	var k models.PublicKey
	err := row.Scan(&k.ID, &k.UserID, &k.KeyID, &k.SPKI, &k.Algorithm, &k.Curve, &k.Label, &k.Status, &k.PublishedAt, &k.RevokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &k, nil
}

func (r *PublicKeyRepository) CreateChallenge(ctx context.Context, userID, nonce string, expiresAt time.Time) error {
	_, err := r.db.Exec(ctx,
		`INSERT INTO key_challenges (user_id, nonce, expires_at) VALUES ($1::uuid, $2, $3)`,
		userID, nonce, expiresAt)
	return err
}

// ConsumeChallenge menandai nonce terpakai secara atomik. Nonce hanya sah untuk
// pemilik yang meminta, belum kedaluwarsa, dan belum pernah dipakai.
func (r *PublicKeyRepository) ConsumeChallenge(ctx context.Context, userID, nonce string) error {
	tag, err := r.db.Exec(ctx,
		`UPDATE key_challenges SET used_at = now()
		 WHERE user_id::text = $1 AND nonce = $2 AND used_at IS NULL AND expires_at > now()`,
		userID, nonce)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (r *PublicKeyRepository) Create(ctx context.Context, userID, keyID, spkiB64, jwkJSON, label string) (*models.PublicKey, error) {
	k, err := scanKey(r.db.QueryRow(ctx,
		`INSERT INTO public_keys (user_id, key_id, public_key_spki, public_key_jwk, label)
		 VALUES ($1::uuid, $2, $3, $4::jsonb, $5) RETURNING `+keyCols,
		userID, keyID, spkiB64, jwkJSON, label))
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" { // key_id sudah ada
		return nil, ErrKeyExists
	}
	return k, err
}

func (r *PublicKeyRepository) ListByUser(ctx context.Context, userID string) ([]models.PublicKey, error) {
	rows, err := r.db.Query(ctx,
		`SELECT `+keyCols+` FROM public_keys WHERE user_id::text = $1 ORDER BY published_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	keys := []models.PublicKey{}
	for rows.Next() {
		var k models.PublicKey
		if err := rows.Scan(&k.ID, &k.UserID, &k.KeyID, &k.SPKI, &k.Algorithm, &k.Curve, &k.Label, &k.Status, &k.PublishedAt, &k.RevokedAt); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

// Revoke mencabut kunci milik user (soft: baris tetap ada agar verifikasi lama dapat dijelaskan).
func (r *PublicKeyRepository) Revoke(ctx context.Context, userID, id string) (*models.PublicKey, error) {
	k, err := scanKey(r.db.QueryRow(ctx,
		`UPDATE public_keys SET status = 'revoked', revoked_at = now()
		 WHERE id::text = $1 AND user_id::text = $2 AND status = 'active' RETURNING `+keyCols,
		id, userID))
	if !errors.Is(err, ErrNotFound) {
		return k, err
	}
	// Tidak terupdate: bedakan "tidak ada/bukan milik user" dengan "sudah dicabut".
	var status string
	err = r.db.QueryRow(ctx,
		`SELECT status FROM public_keys WHERE id::text = $1 AND user_id::text = $2`, id, userID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return nil, ErrAlreadyRevoked
}

// FindByKeyID mencari public key milik user berdasarkan Key ID (aktif maupun dicabut).
func (r *PublicKeyRepository) FindByKeyID(ctx context.Context, userID, keyID string) (*models.PublicKey, error) {
	return scanKey(r.db.QueryRow(ctx,
		`SELECT `+keyCols+` FROM public_keys WHERE user_id::text = $1 AND key_id = $2`, userID, keyID))
}

// FindIDByKeyID mencari id baris public key (milik siapa pun) berdasarkan Key ID.
// Dipakai untuk menautkan riwayat verifikasi ke kunci yang dikenal.
func (r *PublicKeyRepository) FindIDByKeyID(ctx context.Context, keyID string) (string, error) {
	var id string
	err := r.db.QueryRow(ctx, `SELECT id::text FROM public_keys WHERE key_id = $1`, keyID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return id, err
}

// KeyFilter: filter direktori. OwnerID != nil berarti hanya kunci milik user itu.
type KeyFilter struct {
	OwnerID       *string
	Status        *string // "active" | "revoked"
	Query         *string // nama pemilik, label, atau awalan Key ID
	Limit, Offset int
}

const keySearchFrom = `FROM public_keys pk
  JOIN users u ON u.id = pk.user_id AND u.deleted_at IS NULL
  WHERE ($1::text IS NULL OR pk.user_id::text = $1)
    AND ($2::text IS NULL OR pk.status = $2)
    AND ($3::text IS NULL OR u.full_name ILIKE $3 OR pk.label ILIKE $3 OR pk.key_id::text LIKE $4)`

// Search mencari public key (beserta identitas pemilik) untuk direktori, dengan total untuk paginasi.
func (r *PublicKeyRepository) Search(ctx context.Context, f KeyFilter) ([]models.KeyWithOwner, int, error) {
	var nameLike, idLike *string
	if f.Query != nil {
		esc := textutil.EscapeLike(*f.Query)
		n, k := "%"+esc+"%", strings.ToLower(esc)+"%"
		nameLike, idLike = &n, &k
	}
	args := []any{f.OwnerID, f.Status, nameLike, idLike}

	var total int
	if err := r.db.QueryRow(ctx, `SELECT count(*) `+keySearchFrom, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := r.db.Query(ctx,
		`SELECT pk.id::text, pk.user_id::text, pk.key_id, pk.public_key_spki, pk.algorithm, pk.curve, pk.label,
		        pk.status, pk.published_at, pk.revoked_at, u.full_name, u.email::text, u.email_verified `+
			keySearchFrom+` ORDER BY pk.published_at DESC, pk.id DESC LIMIT $5 OFFSET $6`,
		append(args, f.Limit, f.Offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := []models.KeyWithOwner{}
	for rows.Next() {
		var k models.KeyWithOwner
		if err := rows.Scan(&k.ID, &k.UserID, &k.KeyID, &k.SPKI, &k.Algorithm, &k.Curve, &k.Label, &k.Status,
			&k.PublishedAt, &k.RevokedAt, &k.OwnerName, &k.OwnerEmail, &k.EmailVerified); err != nil {
			return nil, 0, err
		}
		out = append(out, k)
	}
	return out, total, rows.Err()
}
