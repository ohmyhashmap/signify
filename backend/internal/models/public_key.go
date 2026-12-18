package models

import "time"

type PublicKey struct {
	ID          string
	UserID      string
	KeyID       string
	SPKI        string // base64 DER SPKI
	Algorithm   string
	Curve       string
	Label       string
	Status      string // "active" | "revoked"
	PublishedAt time.Time
	RevokedAt   *time.Time
}

// KeyWithOwner: public key beserta identitas akun pemiliknya (untuk direktori).
type KeyWithOwner struct {
	PublicKey
	OwnerName     string
	OwnerEmail    string
	EmailVerified bool
}
