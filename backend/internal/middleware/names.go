package middleware

// Nama cookie dan header dipakai bersama oleh middleware dan handler.
const (
	SessionCookie = "signify_session"
	CSRFCookie    = "signify_csrf"
	CSRFHeader    = "X-CSRF-Token"
	userKey       = "user"
)
