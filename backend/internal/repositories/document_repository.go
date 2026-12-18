package repositories

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type DocumentRepository struct{ db *pgxpool.Pool }

func NewDocumentRepository(db *pgxpool.Pool) *DocumentRepository { return &DocumentRepository{db: db} }

// SignedDocInput: metadata penandatanganan. Isi dokumen tidak pernah sampai ke server.
type SignedDocInput struct {
	UserID, PublicKeyID string
	Filename, MimeType  string
	SizeBytes           int64
	SHA256Hex           string
	RHex, SHex          string
	SignedAt            time.Time // klaim penandatangan, bukan waktu tepercaya
}

// CreateSigned menyimpan dokumen + signature dalam satu transaksi (keduanya atau tidak sama sekali).
func (r *DocumentRepository) CreateSigned(ctx context.Context, in SignedDocInput) (string, error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op bila sudah commit

	var docID string
	err = tx.QueryRow(ctx,
		`INSERT INTO signed_documents (user_id, filename, mime_type, size_bytes, sha256_hex)
		 VALUES ($1::uuid, $2, $3, $4, $5) RETURNING id::text`,
		in.UserID, in.Filename, in.MimeType, in.SizeBytes, in.SHA256Hex).Scan(&docID)
	if err != nil {
		return "", err
	}
	_, err = tx.Exec(ctx,
		`INSERT INTO signatures (document_id, public_key_id, r_hex, s_hex, claimed_signed_at)
		 VALUES ($1::uuid, $2::uuid, $3, $4, $5)`,
		docID, in.PublicKeyID, in.RHex, in.SHex, in.SignedAt)
	if err != nil {
		return "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", err
	}
	return docID, nil
}
