// Package cryptoverify memverifikasi public key ECDSA P-256 dan signature P1363
// yang dihasilkan Web Crypto di browser. Hanya memakai pustaka standar Go.
package cryptoverify

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math/big"
)

var ErrInvalidKey = errors.New("public key bukan ECDSA P-256 yang valid")

// ParsedKey: hasil parsing SPKI. Semua nilai diturunkan server dari byte kunci,
// bukan dipercaya dari klien.
type ParsedKey struct {
	Pub   *ecdsa.PublicKey
	KeyID string            // hex SHA-256 dari SPKI DER
	JWK   map[string]string // {kty, crv, x, y}
}

// ParseSPKI mem-parsing SPKI DER, memastikan kurva P-256 dan titik berada pada kurva,
// serta menolak encoding DER yang tidak kanonik (agar satu kunci = satu Key ID).
func ParseSPKI(der []byte) (*ParsedKey, error) {
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, ErrInvalidKey
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, ErrInvalidKey
	}
	canonical, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil || !bytes.Equal(canonical, der) {
		return nil, ErrInvalidKey
	}
	ecdhKey, err := pub.ECDH() // gagal bila titik tidak berada pada kurva
	if err != nil {
		return nil, ErrInvalidKey
	}
	raw := ecdhKey.Bytes() // 0x04 || X(32) || Y(32)
	if len(raw) != 65 {
		return nil, ErrInvalidKey
	}
	sum := sha256.Sum256(der)
	return &ParsedKey{
		Pub:   pub,
		KeyID: hex.EncodeToString(sum[:]),
		JWK: map[string]string{
			"kty": "EC",
			"crv": "P-256",
			"x":   base64.RawURLEncoding.EncodeToString(raw[1:33]),
			"y":   base64.RawURLEncoding.EncodeToString(raw[33:65]),
		},
	}, nil
}

// PublishMessage: pesan yang harus ditandatangani klien saat mempublikasikan kunci.
// Berisi nonce server dan Key ID sehingga bukti tidak bisa dipakai ulang untuk kunci/sesi lain.
func PublishMessage(nonce, keyID string) []byte {
	return []byte("signify:publish:v1:" + nonce + ":" + keyID)
}

// VerifyP1363 memverifikasi signature ECDSA berformat IEEE P1363 (r‖s, 64 byte)
// atas SHA-256(message), sesuai keluaran crypto.subtle.sign di browser.
func VerifyP1363(pub *ecdsa.PublicKey, message, sig []byte) bool {
	digest := sha256.Sum256(message)
	return VerifyDigestP1363(pub, digest[:], sig)
}

// VerifyDigestP1363 memverifikasi signature atas digest SHA-256 yang sudah dihitung.
// Dipakai server untuk memeriksa metadata penandatanganan tanpa memiliki dokumennya:
// Web Crypto menandatangani SHA-256(dokumen), sehingga hash tersebut cukup untuk verifikasi.
func VerifyDigestP1363(pub *ecdsa.PublicKey, digest, sig []byte) bool {
	if pub == nil || len(digest) != sha256.Size || len(sig) != 64 {
		return false
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	der, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	if err != nil {
		return false
	}
	return ecdsa.VerifyASN1(pub, digest, der)
}
