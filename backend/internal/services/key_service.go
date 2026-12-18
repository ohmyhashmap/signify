package services

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"signify/backend/internal/cryptoverify"
	"signify/backend/internal/models"
	"signify/backend/internal/repositories"
	"signify/backend/internal/textutil"
)

const challengeTTL = 5 * time.Minute

var nonceRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

type KeyStore interface {
	CreateChallenge(ctx context.Context, userID, nonce string, expiresAt time.Time) error
	ConsumeChallenge(ctx context.Context, userID, nonce string) error
	Create(ctx context.Context, userID, keyID, spkiB64, jwkJSON, label string) (*models.PublicKey, error)
	ListByUser(ctx context.Context, userID string) ([]models.PublicKey, error)
	Revoke(ctx context.Context, userID, id string) (*models.PublicKey, error)
	Search(ctx context.Context, f repositories.KeyFilter) ([]models.KeyWithOwner, int, error)
}

type KeyService struct {
	keys     KeyStore
	activity ActivityStore
}

func NewKeyService(keys KeyStore, activity ActivityStore) *KeyService {
	return &KeyService{keys: keys, activity: activity}
}

// IssueChallenge mengeluarkan nonce acak sekali pakai (CSPRNG) untuk proof of possession.
func (s *KeyService) IssueChallenge(ctx context.Context, userID string) (string, time.Time, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", time.Time{}, err
	}
	nonce := hex.EncodeToString(buf)
	expires := time.Now().Add(challengeTTL)
	if err := s.keys.CreateChallenge(ctx, userID, nonce, expires); err != nil {
		return "", time.Time{}, err
	}
	return nonce, expires, nil
}

type PublishInput struct {
	SPKIBase64      string // SPKI DER, base64 standar
	Label           string
	Nonce           string
	SignatureBase64 string // 64 byte r‖s (P1363), base64 standar
}

// Publish memverifikasi bahwa pengunggah memegang private key (menandatangani nonce),
// lalu menyimpan public key. Private key tidak pernah diterima server.
func (s *KeyService) Publish(ctx context.Context, userID string, in PublishInput, ip string) (*models.PublicKey, error) {
	label := strings.TrimSpace(in.Label)
	if utf8.RuneCountInString(label) > 80 {
		return nil, &ValidationError{"Label maksimal 80 karakter"}
	}
	if !nonceRe.MatchString(in.Nonce) {
		return nil, &ValidationError{"Tantangan tidak valid"}
	}
	der, err := base64.StdEncoding.DecodeString(in.SPKIBase64)
	if err != nil || len(der) == 0 || len(der) > 300 {
		return nil, &ValidationError{"Format public key tidak valid"}
	}
	sig, err := base64.StdEncoding.DecodeString(in.SignatureBase64)
	if err != nil || len(sig) != 64 {
		return nil, &ValidationError{"Format signature tidak valid"}
	}
	parsed, err := cryptoverify.ParseSPKI(der)
	if err != nil {
		return nil, &ValidationError{"Public key harus ECDSA P-256 yang valid"}
	}

	// Nonce dibakar sebelum verifikasi: percobaan gagal tidak bisa diulang dengan nonce yang sama.
	if err := s.keys.ConsumeChallenge(ctx, userID, in.Nonce); err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, &ValidationError{"Tantangan tidak valid atau kedaluwarsa. Coba lagi"}
		}
		return nil, err
	}
	if !cryptoverify.VerifyP1363(parsed.Pub, cryptoverify.PublishMessage(in.Nonce, parsed.KeyID), sig) {
		_ = s.activity.Log(ctx, userID, "KEY_PUBLISHED", "FAILED", ip)
		return nil, &ValidationError{"Bukti kepemilikan private key tidak valid"}
	}

	jwk, err := json.Marshal(parsed.JWK)
	if err != nil {
		return nil, err
	}
	// base64 yang disimpan dinormalisasi dari byte hasil parse (bukan string kiriman klien).
	key, err := s.keys.Create(ctx, userID, parsed.KeyID, base64.StdEncoding.EncodeToString(der), string(jwk), label)
	if err != nil {
		return nil, err
	}
	_ = s.activity.Log(ctx, userID, "KEY_PUBLISHED", "SUCCESS", ip)
	return key, nil
}

func (s *KeyService) ListMine(ctx context.Context, userID string) ([]models.PublicKey, error) {
	return s.keys.ListByUser(ctx, userID)
}

func (s *KeyService) Revoke(ctx context.Context, userID, id, ip string) (*models.PublicKey, error) {
	key, err := s.keys.Revoke(ctx, userID, id)
	if err != nil {
		return nil, err
	}
	_ = s.activity.Log(ctx, userID, "KEY_REVOKED", "SUCCESS", ip)
	return key, nil
}

type KeySearchInput struct {
	Scope, Status, Query string // Scope: "mine" (default) | "all"
	Page, Limit          int
}

// Search melayani daftar kunci milik sendiri (scope=mine) atau direktori seluruh pengguna (scope=all).
func (s *KeyService) Search(ctx context.Context, userID string, in KeySearchInput) ([]models.KeyWithOwner, int, int, int, error) {
	f := repositories.KeyFilter{Status: optional(in.Status), Query: optional(in.Query)}
	switch strings.TrimSpace(in.Scope) {
	case "", "mine":
		f.OwnerID = &userID
	case "all":
	default:
		return nil, 0, 0, 0, &ValidationError{"Scope tidak dikenal"}
	}
	if f.Status != nil && *f.Status != "active" && *f.Status != "revoked" {
		return nil, 0, 0, 0, &ValidationError{"Status tidak dikenal"}
	}
	if f.Query != nil && utf8.RuneCountInString(*f.Query) > 100 {
		return nil, 0, 0, 0, &ValidationError{"Kata kunci terlalu panjang"}
	}
	page := textutil.Clamp(in.Page, 1, 1_000_000, 1)
	limit := textutil.Clamp(in.Limit, 1, 100, 50)
	f.Limit, f.Offset = limit, (page-1)*limit

	items, total, err := s.keys.Search(ctx, f)
	return items, total, page, limit, err
}
