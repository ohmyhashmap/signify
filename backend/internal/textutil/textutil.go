// Package textutil berisi helper teks murni (hanya pustaka standar).
package textutil

import (
	"strings"
	"unicode/utf8"
)

// MaskEmail menyamarkan email untuk tampilan publik: "alice@mail.com" -> "a***@mail.com".
func MaskEmail(email string) string {
	at := strings.LastIndex(email, "@")
	if at < 1 {
		return "***"
	}
	first, _ := utf8.DecodeRuneInString(email)
	return string(first) + "***" + email[at:]
}

var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// EscapeLike menetralkan karakter khusus LIKE/ILIKE agar input pencarian dianggap teks biasa.
func EscapeLike(s string) string { return likeEscaper.Replace(s) }

// Clamp membatasi n ke [min, max]; nilai <= 0 diganti def.
func Clamp(n, min, max, def int) int {
	if n <= 0 {
		n = def
	}
	if n < min {
		return min
	}
	if n > max {
		return max
	}
	return n
}
