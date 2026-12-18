// Package repositories adalah lapisan akses data (hanya SQL berparameter).
package repositories

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"signify/backend/internal/models"
)

var (
	ErrNotFound   = errors.New("data tidak ditemukan")
	ErrEmailTaken = errors.New("email sudah terdaftar")
)

type UserRepository struct{ db *pgxpool.Pool }

func NewUserRepository(db *pgxpool.Pool) *UserRepository { return &UserRepository{db: db} }

// id dan email di-cast ::text agar pemindaian ke string selalu aman.
const userCols = `id::text, email::text, full_name, password_hash, email_verified, token_version, created_at`

func scanUser(row pgx.Row) (*models.User, error) {
	var u models.User
	err := row.Scan(&u.ID, &u.Email, &u.FullName, &u.PasswordHash, &u.EmailVerified, &u.TokenVersion, &u.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func (r *UserRepository) Create(ctx context.Context, email, fullName, passwordHash string) (*models.User, error) {
	u, err := scanUser(r.db.QueryRow(ctx,
		`INSERT INTO users (email, full_name, password_hash) VALUES ($1, $2, $3) RETURNING `+userCols,
		email, fullName, passwordHash))
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" { // unique_violation
		return nil, ErrEmailTaken
	}
	return u, err
}

func (r *UserRepository) FindByEmail(ctx context.Context, email string) (*models.User, error) {
	return scanUser(r.db.QueryRow(ctx,
		`SELECT `+userCols+` FROM users WHERE email = $1::citext AND deleted_at IS NULL`, email))
}

func (r *UserRepository) FindByID(ctx context.Context, id string) (*models.User, error) {
	u, err := scanUser(r.db.QueryRow(ctx,
		`SELECT `+userCols+` FROM users WHERE id::text = $1 AND deleted_at IS NULL`, id))
	return u, err
}

// BumpTokenVersion membuat semua token lama milik user tidak berlaku lagi.
func (r *UserRepository) BumpTokenVersion(ctx context.Context, id string) error {
	_, err := r.db.Exec(ctx, `UPDATE users SET token_version = token_version + 1 WHERE id::text = $1`, id)
	return err
}
