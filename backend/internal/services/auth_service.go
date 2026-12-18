// Package services berisi logika bisnis; tidak tahu apa pun soal HTTP.
package services

import (
	"context"
	"errors"
	"net/mail"
	"strings"
	"time"
	"unicode/utf8"

	"signify/backend/internal/models"
	"signify/backend/internal/repositories"
	"signify/backend/internal/security"
)

var (
	ErrInvalidCredentials = errors.New("email atau password salah")
	ErrUnauthorized       = errors.New("tidak terautentikasi")
)

// ValidationError membawa pesan yang aman ditampilkan ke pengguna.
type ValidationError struct{ Message string }

func (e *ValidationError) Error() string { return e.Message }

type UserStore interface {
	Create(ctx context.Context, email, fullName, passwordHash string) (*models.User, error)
	FindByEmail(ctx context.Context, email string) (*models.User, error)
	FindByID(ctx context.Context, id string) (*models.User, error)
	BumpTokenVersion(ctx context.Context, id string) error
}

type ActivityStore interface {
	Log(ctx context.Context, userID, action, status, ip string) error
}

type AuthService struct {
	users     UserStore
	activity  ActivityStore
	secret    []byte
	ttl       time.Duration
	dummyHash string
}

func NewAuthService(users UserStore, activity ActivityStore, secret []byte, ttl time.Duration) (*AuthService, error) {
	// Hash tiruan: dipakai saat email tidak ada agar waktu respons tidak membocorkan keberadaan akun.
	dummy, err := security.HashPassword("dummy-password-untuk-menyamakan-waktu")
	if err != nil {
		return nil, err
	}
	return &AuthService{users: users, activity: activity, secret: secret, ttl: ttl, dummyHash: dummy}, nil
}

type RegisterInput struct{ Email, FullName, Password string }

func normalizeEmail(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func validate(in *RegisterInput) error {
	in.Email = normalizeEmail(in.Email)
	in.FullName = strings.TrimSpace(in.FullName)

	if addr, err := mail.ParseAddress(in.Email); err != nil || addr.Address != in.Email || len(in.Email) > 254 {
		return &ValidationError{"Format email tidak valid"}
	}
	if n := utf8.RuneCountInString(in.FullName); n < 2 || n > 120 {
		return &ValidationError{"Nama lengkap harus 2–120 karakter"}
	}
	if n := utf8.RuneCountInString(in.Password); n < 10 {
		return &ValidationError{"Password minimal 10 karakter"}
	}
	if len(in.Password) > 128 { // batas byte: cegah beban hashing berlebihan
		return &ValidationError{"Password maksimal 128 karakter"}
	}
	return nil
}

func (s *AuthService) Register(ctx context.Context, in RegisterInput) (*models.User, error) {
	if err := validate(&in); err != nil {
		return nil, err
	}
	hash, err := security.HashPassword(in.Password)
	if err != nil {
		return nil, err
	}
	return s.users.Create(ctx, in.Email, in.FullName, hash) // ErrEmailTaken dari repository
}

// Login memverifikasi kredensial dan mengembalikan user + token sesi.
func (s *AuthService) Login(ctx context.Context, email, password, ip string) (*models.User, string, error) {
	user, err := s.users.FindByEmail(ctx, normalizeEmail(email))
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			security.VerifyPassword(password, s.dummyHash)
			return nil, "", ErrInvalidCredentials
		}
		return nil, "", err
	}
	if !security.VerifyPassword(password, user.PasswordHash) {
		_ = s.activity.Log(ctx, user.ID, "LOGIN", "FAILED", ip)
		return nil, "", ErrInvalidCredentials
	}
	token, err := security.NewToken(s.secret, user.ID, user.TokenVersion, s.ttl)
	if err != nil {
		return nil, "", err
	}
	_ = s.activity.Log(ctx, user.ID, "LOGIN", "SUCCESS", ip)
	return user, token, nil
}

// Logout menaikkan token_version sehingga token yang sudah beredar langsung tidak berlaku.
func (s *AuthService) Logout(ctx context.Context, userID, ip string) error {
	if err := s.users.BumpTokenVersion(ctx, userID); err != nil {
		return err
	}
	_ = s.activity.Log(ctx, userID, "LOGOUT", "SUCCESS", ip)
	return nil
}

// Authenticate mengubah token menjadi user, menolak token kedaluwarsa atau sudah dicabut.
func (s *AuthService) Authenticate(ctx context.Context, rawToken string) (*models.User, error) {
	claims, err := security.ParseToken(s.secret, rawToken)
	if err != nil {
		return nil, ErrUnauthorized
	}
	user, err := s.users.FindByID(ctx, claims.Subject)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, ErrUnauthorized
		}
		return nil, err
	}
	if user.TokenVersion != claims.TokenVersion {
		return nil, ErrUnauthorized
	}
	return user, nil
}
