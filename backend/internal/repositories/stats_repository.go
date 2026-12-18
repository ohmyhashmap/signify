package repositories

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"

	"signify/backend/internal/models"
)

type StatsRepository struct{ db *pgxpool.Pool }

func NewStatsRepository(db *pgxpool.Pool) *StatsRepository { return &StatsRepository{db: db} }

// ForUser menghitung statistik dashboard milik satu user dalam satu query.
func (r *StatsRepository) ForUser(ctx context.Context, userID string) (models.DashboardStats, error) {
	var s models.DashboardStats
	err := r.db.QueryRow(ctx, `SELECT
	  (SELECT count(*) FROM signed_documents WHERE user_id::text = $1 AND deleted_at IS NULL),
	  (SELECT count(*) FROM verification_logs WHERE user_id::text = $1 AND result = 'VALID'),
	  (SELECT count(*) FROM verification_logs WHERE user_id::text = $1 AND result = 'INVALID'),
	  (SELECT count(*) FROM public_keys WHERE user_id::text = $1),
	  (SELECT count(*) FROM public_keys WHERE user_id::text = $1 AND status = 'active')`, userID).
		Scan(&s.DocumentsSigned, &s.VerificationsValid, &s.VerificationsInvalid, &s.PublicKeys, &s.ActiveKeys)
	return s, err
}
