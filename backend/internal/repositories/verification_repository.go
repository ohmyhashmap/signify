package repositories

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

type VerificationRepository struct{ db *pgxpool.Pool }

func NewVerificationRepository(db *pgxpool.Pool) *VerificationRepository {
	return &VerificationRepository{db: db}
}

// VerificationInput: hasil verifikasi yang dilaporkan browser. Server tidak memiliki dokumen,
// jadi nilai-nilai ini adalah laporan klien, bukan hasil pemeriksaan ulang oleh server.
type VerificationInput struct {
	UserID        string
	PublicKeyID   *string
	Filename      string
	ComputedHash  *string
	ClaimedHash   *string
	HashMatch     *bool
	ECDSAValid    *bool
	Result        string
	FailureReason *string
}

func (r *VerificationRepository) Create(ctx context.Context, in VerificationInput) (string, error) {
	var id string
	err := r.db.QueryRow(ctx,
		`INSERT INTO verification_logs
		   (user_id, public_key_id, document_filename, computed_hash_hex, claimed_hash_hex,
		    hash_match, ecdsa_valid, result, failure_reason)
		 VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, $9) RETURNING id::text`,
		in.UserID, in.PublicKeyID, in.Filename, in.ComputedHash, in.ClaimedHash,
		in.HashMatch, in.ECDSAValid, in.Result, in.FailureReason).Scan(&id)
	return id, err
}
