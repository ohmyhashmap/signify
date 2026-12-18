package middleware

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// BodyLimit membatasi ukuran body request JSON (metadata saja, bukan dokumen).
func BodyLimit(maxBytes int64) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxBytes)
		c.Next()
	}
}
