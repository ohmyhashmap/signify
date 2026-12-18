// Package models berisi struktur data domain.
package models

import "time"

type User struct {
	ID            string
	Email         string
	FullName      string
	PasswordHash  string
	EmailVerified bool
	TokenVersion  int
	CreatedAt     time.Time
}
