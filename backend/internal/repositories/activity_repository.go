package repositories

import (
	"context"
	"net"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"signify/backend/internal/models"
	"signify/backend/internal/textutil"
)

type ActivityRepository struct{ db *pgxpool.Pool }

func NewActivityRepository(db *pgxpool.Pool) *ActivityRepository { return &ActivityRepository{db: db} }

// Log mencatat aktivitas. Hanya metadata; jangan pernah memasukkan private key atau isi dokumen.
func (r *ActivityRepository) Log(ctx context.Context, userID, action, status, ip string) error {
	var ipArg any // NULL bila bukan IP valid
	if parsed := net.ParseIP(ip); parsed != nil {
		ipArg = parsed.String()
	}
	_, err := r.db.Exec(ctx,
		`INSERT INTO activity_logs (user_id, action, status, ip_address) VALUES ($1::uuid, $2, $3, $4::inet)`,
		userID, action, status, ipArg)
	return err
}

// LogWithFile seperti Log, tetapi menyertakan nama berkas (metadata saja, bukan isi dokumen).
func (r *ActivityRepository) LogWithFile(ctx context.Context, userID, action, status, ip, filename string) error {
	var ipArg any
	if parsed := net.ParseIP(ip); parsed != nil {
		ipArg = parsed.String()
	}
	_, err := r.db.Exec(ctx,
		`INSERT INTO activity_logs (user_id, action, status, ip_address, ref_filename)
		 VALUES ($1::uuid, $2, $3, $4::inet, $5)`,
		userID, action, status, ipArg, filename)
	return err
}

// ActivityFilter: semua filter opsional (nil = tidak difilter).
type ActivityFilter struct {
	UserID         string
	Action, Status *string
	Query          *string    // nama berkas (mengandung)
	From, To       *time.Time // From inklusif, To eksklusif
	Limit, Offset  int
}

const activityWhere = `user_id::text = $1
  AND ($2::text IS NULL OR action = $2)
  AND ($3::text IS NULL OR status = $3)
  AND ($4::timestamptz IS NULL OR created_at >= $4)
  AND ($5::timestamptz IS NULL OR created_at < $5)
  AND ($6::text IS NULL OR ref_filename ILIKE $6)`

// List mengembalikan aktivitas milik satu user (terbaru dulu) beserta total untuk paginasi.
// Alamat IP sengaja tidak ikut dikembalikan.
func (r *ActivityRepository) List(ctx context.Context, f ActivityFilter) ([]models.Activity, int, error) {
	var pattern *string
	if f.Query != nil {
		p := "%" + textutil.EscapeLike(*f.Query) + "%"
		pattern = &p
	}
	args := []any{f.UserID, f.Action, f.Status, f.From, f.To, pattern}

	var total int
	if err := r.db.QueryRow(ctx, `SELECT count(*) FROM activity_logs WHERE `+activityWhere, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := r.db.Query(ctx,
		`SELECT id::text, action, status, ref_filename, created_at FROM activity_logs WHERE `+activityWhere+
			` ORDER BY created_at DESC, id DESC LIMIT $7 OFFSET $8`,
		append(args, f.Limit, f.Offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	items := []models.Activity{}
	for rows.Next() {
		var a models.Activity
		if err := rows.Scan(&a.ID, &a.Action, &a.Status, &a.RefFilename, &a.CreatedAt); err != nil {
			return nil, 0, err
		}
		items = append(items, a)
	}
	return items, total, rows.Err()
}
