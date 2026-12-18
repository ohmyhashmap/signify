// Package config memuat konfigurasi dari environment variable.
package config

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

type Config struct {
	Env            string // "development" | "production"
	Port           string
	DatabaseURL    string
	AllowedOrigins []string
	JWTSecret      []byte
	TokenTTL       time.Duration
	CookieSameSite http.SameSite
}

// Load membaca env dan menolak konfigurasi yang tidak lengkap atau lemah.
func Load() (*Config, error) {
	cfg := &Config{
		Env:            getenv("APP_ENV", "development"),
		Port:           getenv("PORT", "8080"),
		DatabaseURL:    os.Getenv("DATABASE_URL"),
		AllowedOrigins: splitCSV(getenv("ALLOWED_ORIGINS", "http://localhost:5173")),
		TokenTTL:       2 * time.Hour,
	}
	if cfg.DatabaseURL == "" {
		return nil, errors.New("DATABASE_URL wajib diisi")
	}

	secret := os.Getenv("JWT_SECRET")
	if len(secret) < 32 {
		return nil, errors.New("JWT_SECRET wajib diisi minimal 32 karakter acak")
	}
	cfg.JWTSecret = []byte(secret)

	switch strings.ToLower(getenv("COOKIE_SAMESITE", "lax")) {
	case "lax":
		cfg.CookieSameSite = http.SameSiteLaxMode
	case "strict":
		cfg.CookieSameSite = http.SameSiteStrictMode
	case "none":
		if !cfg.IsProduction() {
			return nil, errors.New("COOKIE_SAMESITE=none hanya untuk production (HTTPS)")
		}
		cfg.CookieSameSite = http.SameSiteNoneMode
	default:
		return nil, fmt.Errorf("COOKIE_SAMESITE tidak dikenal: %q", os.Getenv("COOKIE_SAMESITE"))
	}
	return cfg, nil
}

func (c *Config) IsProduction() bool { return c.Env == "production" }

// CookieSecure: cookie hanya dikirim lewat HTTPS pada production.
func (c *Config) CookieSecure() bool { return c.IsProduction() }

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
