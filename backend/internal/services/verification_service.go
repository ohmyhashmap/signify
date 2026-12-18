package services

import (
	"context"
	"errors"
	"strings"
	"unicode/utf8"

	"signify/backend/internal/repositories"
)

var allowedFailureReasons = map[string]bool{
	"HASH_MISMATCH": true, "SIGNATURE_INVALID": true, "KEY_MISMATCH": true,
	"MALFORMED_SIGNATURE": true, "INVALID_PUBLIC_KEY": true, "UNSUPPORTED_FORMAT": true,
}

type VerificationStore interface {
	Create(ctx context.Context, in repositories.VerificationInput) (string, error)
}

type KeyIDResolver interface {
	FindIDByKeyID(ctx context.Context, keyID string) (string, error)
}

type VerificationService struct {
	store    VerificationStore
	keys     KeyIDResolver
	activity FileActivityStore
}

func NewVerificationService(store VerificationStore, keys KeyIDResolver, activity FileActivityStore) *VerificationService {
	return &VerificationService{store: store, keys: keys, activity: activity}
}

type RecordVerificationInput struct {
	Filename      string
	ComputedHash  *string
	ClaimedHash   *string
	HashMatch     *bool
	ECDSAValid    *bool
	Result        string
	FailureReason *string
	KeyID         *string
}

// Record menyimpan hasil verifikasi yang dilaporkan browser. Server hanya memastikan data
// konsisten satu sama lain; ia tidak dapat memverifikasi ulang karena tidak memiliki dokumen.
func (s *VerificationService) Record(ctx context.Context, userID string, in RecordVerificationInput, ip string) (string, error) {
	bad := func(msg string) (string, error) { return "", &ValidationError{msg} }

	name := strings.TrimSpace(in.Filename)
	if n := utf8.RuneCountInString(name); n < 1 || n > 255 || strings.ContainsAny(name, "/\\") || hasControl(name) {
		return bad("Nama berkas tidak valid")
	}
	for _, h := range []*string{in.ComputedHash, in.ClaimedHash, in.KeyID} {
		if h != nil && !hex64Re.MatchString(*h) {
			return bad("Format hash atau Key ID tidak valid")
		}
	}
	if in.Result != "VALID" && in.Result != "INVALID" {
		return bad("Hasil verifikasi tidak valid")
	}
	if in.FailureReason != nil && !allowedFailureReasons[*in.FailureReason] {
		return bad("Alasan kegagalan tidak dikenal")
	}
	// Konsistensi internal laporan.
	if in.Result == "VALID" {
		if in.HashMatch == nil || !*in.HashMatch || in.ECDSAValid == nil || !*in.ECDSAValid || in.FailureReason != nil {
			return bad("Data verifikasi tidak konsisten")
		}
	} else if in.FailureReason == nil {
		return bad("Verifikasi gagal harus menyertakan alasan")
	}
	if in.ComputedHash != nil && in.ClaimedHash != nil && in.HashMatch != nil &&
		(*in.ComputedHash == *in.ClaimedHash) != *in.HashMatch {
		return bad("Data verifikasi tidak konsisten")
	}

	var publicKeyID *string
	if in.KeyID != nil {
		id, err := s.keys.FindIDByKeyID(ctx, *in.KeyID)
		if err == nil {
			publicKeyID = &id
		} else if !errors.Is(err, repositories.ErrNotFound) {
			return "", err
		}
	}

	id, err := s.store.Create(ctx, repositories.VerificationInput{
		UserID: userID, PublicKeyID: publicKeyID, Filename: name,
		ComputedHash: in.ComputedHash, ClaimedHash: in.ClaimedHash,
		HashMatch: in.HashMatch, ECDSAValid: in.ECDSAValid,
		Result: in.Result, FailureReason: in.FailureReason,
	})
	if err != nil {
		return "", err
	}
	action, status := "DOC_VERIFIED", "SUCCESS"
	if in.Result == "INVALID" {
		action, status = "VERIFY_FAILED", "FAILED"
	}
	_ = s.activity.LogWithFile(ctx, userID, action, status, ip, name)
	return id, nil
}
