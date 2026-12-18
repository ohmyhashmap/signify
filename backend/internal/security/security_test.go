package security

import (
	"strings"
	"testing"
	"time"
)

func TestPasswordRoundTrip(t *testing.T) {
	h, err := HashPassword("kata-sandi-panjang-123")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$") {
		t.Fatalf("format hash salah: %s", h)
	}
	if !VerifyPassword("kata-sandi-panjang-123", h) {
		t.Error("password benar harus lolos")
	}
	if VerifyPassword("kata-sandi-panjang-124", h) {
		t.Error("password salah harus ditolak")
	}
}

func TestPasswordSaltUnique(t *testing.T) {
	a, _ := HashPassword("sama")
	b, _ := HashPassword("sama")
	if a == b {
		t.Error("salt harus acak sehingga hash berbeda")
	}
}

func TestVerifyMalformedHash(t *testing.T) {
	for _, bad := range []string{"", "x", "$argon2id$v=19$m=1$salt", "$bcrypt$a$b$c$d", "$argon2id$v=19$m=65536,t=3,p=2$!!$!!"} {
		if VerifyPassword("apa-saja", bad) {
			t.Errorf("hash rusak harus ditolak: %q", bad)
		}
	}
}

var secret = []byte("0123456789abcdef0123456789abcdef")

func TestTokenRoundTrip(t *testing.T) {
	tok, err := NewToken(secret, "user-1", 3, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseToken(secret, tok)
	if err != nil || c.Subject != "user-1" || c.TokenVersion != 3 {
		t.Fatalf("klaim salah: %+v err=%v", c, err)
	}
}

func TestTokenRejected(t *testing.T) {
	good, _ := NewToken(secret, "u", 0, time.Minute)
	expired, _ := NewToken(secret, "u", 0, -time.Minute)
	if _, err := ParseToken([]byte("secret-lain-secret-lain-secret-lain"), good); err == nil {
		t.Error("secret berbeda harus ditolak")
	}
	if _, err := ParseToken(secret, expired); err == nil {
		t.Error("token kedaluwarsa harus ditolak")
	}
	if _, err := ParseToken(secret, "bukan.token.jwt"); err == nil {
		t.Error("token sampah harus ditolak")
	}
}
