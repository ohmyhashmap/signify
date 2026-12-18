package middleware

import (
	"crypto/subtle"
	"net/http"

	"github.com/gin-gonic/gin"
)

// CSRF menerapkan pola double-submit: request yang mengubah state wajib membawa
// header X-CSRF-Token yang sama dengan cookie signify_csrf. Situs lain tidak bisa
// membaca atau mengatur cookie ini untuk origin kita, sehingga tidak bisa memalsukan header.
func CSRF() gin.HandlerFunc {
	return func(c *gin.Context) {
		switch c.Request.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			c.Next()
			return
		}
		cookie, err := c.Cookie(CSRFCookie)
		header := c.GetHeader(CSRFHeader)
		if err != nil || cookie == "" || header == "" ||
			subtle.ConstantTimeCompare([]byte(cookie), []byte(header)) != 1 {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "token CSRF tidak valid"})
			return
		}
		c.Next()
	}
}
