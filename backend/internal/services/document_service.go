package services

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"signify/backend/internal/cryptoverify"
	"signify/backend/internal/models"
	"signify/backend/internal/repositories"
)

const maxDocBytes = 1 << 30 // batas wajar metadata (1 GiB); batas praktis browser lebih kecil

var (
	hex64Re = regexp.MustCompile(`^[0-9a-f]{64}$`)
	mimeRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9!#$&^_.+-]*/[a-z0-9][a-z0-9!#$&^_.+-]*$`)
)

type DocumentStore interface {
	CreateSigned(ctx context.Context, in repositories.SignedDocInput) (string, error)
}

type KeyLookup interface {
	FindByKeyID(ctx context.Context, userID, keyID string) (*models.PublicKey, error)
}

type FileActivityStore interface {
	LogWithFile(ctx context.Context, userID, action, status, ip, filename string) error
}

type DocumentService struct {
	docs     DocumentStore
	keys     KeyLookup
	activity FileActivityStore
}

func NewDocumentService(docs DocumentStore, keys KeyLookup, activity FileActivityStore) *DocumentService {
	return &DocumentService{docs: docs, keys: keys, activity: activity}
}

type RecordSignedInput struct {
	Filename, MimeType string
	SizeBytes          int64
	SHA256Hex          string
	KeyID              string
	RHex, SHex         string
	SignedAt           string // RFC 3339
}

// RecordSigned mencatat metadata penandatanganan. Server TIDAK menerima dokumen; ia memeriksa bahwa
// (r,s) memang tanda tangan sah atas hash yang diklaim oleh public key terpublikasi milik user.
func (s *DocumentService) RecordSigned(ctx context.Context, userID string, in RecordSignedInput, ip string) (string, error) {
	name := strings.TrimSpace(in.Filename)
	if n := utf8.RuneCountInString(name); n < 1 || n > 255 || strings.ContainsAny(name, "/\\") || hasControl(name) {
		return "", &ValidationError{"Nama berkas tidak valid"}
	}
	mime := strings.ToLower(strings.TrimSpace(in.MimeType))
	if mime == "" {
		mime = "application/octet-stream"
	}
	if len(mime) > 127 || !mimeRe.MatchString(mime) {
		return "", &ValidationError{"Tipe berkas tidak valid"}
	}
	if in.SizeBytes < 1 || in.SizeBytes > maxDocBytes {
		return "", &ValidationError{"Ukuran berkas tidak valid"}
	}
	if !hex64Re.MatchString(in.SHA256Hex) || !hex64Re.MatchString(in.KeyID) ||
		!hex64Re.MatchString(in.RHex) || !hex64Re.MatchString(in.SHex) {
		return "", &ValidationError{"Format hash atau signature tidak valid"}
	}
	signedAt, err := time.Parse(time.RFC3339Nano, in.SignedAt)
	if err != nil {
		return "", &ValidationError{"Format timestamp tidak valid"}
	}

	key, err := s.keys.FindByKeyID(ctx, userID, in.KeyID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return "", &ValidationError{"Public key penandatangan belum dipublikasikan di akun Anda"}
		}
		return "", err
	}
	if key.Status != "active" {
		return "", &ValidationError{"Public key penandatangan sudah dicabut"}
	}

	der, err := base64.StdEncoding.DecodeString(key.SPKI)
	if err != nil {
		return "", err
	}
	parsed, err := cryptoverify.ParseSPKI(der)
	if err != nil {
		return "", err
	}
	digest, _ := hex.DecodeString(in.SHA256Hex) // regex menjamin hex valid
	sig, _ := hex.DecodeString(in.RHex + in.SHex)
	if !cryptoverify.VerifyDigestP1363(parsed.Pub, digest, sig) {
		_ = s.activity.LogWithFile(ctx, userID, "DOC_SIGNED", "FAILED", ip, name)
		return "", &ValidationError{"Signature tidak cocok dengan hash dan public key yang diklaim"}
	}

	id, err := s.docs.CreateSigned(ctx, repositories.SignedDocInput{
		UserID: userID, PublicKeyID: key.ID, Filename: name, MimeType: mime, SizeBytes: in.SizeBytes,
		SHA256Hex: in.SHA256Hex, RHex: in.RHex, SHex: in.SHex, SignedAt: signedAt,
	})
	if err != nil {
		return "", err
	}
	_ = s.activity.LogWithFile(ctx, userID, "DOC_SIGNED", "SUCCESS", ip, name)
	return id, nil
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}
