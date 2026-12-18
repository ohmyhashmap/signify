package middleware

import (
	"context"
	"net/http"

	"github.com/gin-gonic/gin"

	"signify/backend/internal/models"
)

type Authenticator interface {
	Authenticate(ctx context.Context, rawToken string) (*models.User, error)
}

// RequireAuth membaca cookie sesi, memverifikasinya, dan menyimpan user di konteks.
func RequireAuth(auth Authenticator) gin.HandlerFunc {
	return func(c *gin.Context) {
		token, err := c.Cookie(SessionCookie)
		if err != nil || token == "" {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Silakan login terlebih dahulu"})
			return
		}
		user, err := auth.Authenticate(c.Request.Context(), token)
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Sesi tidak valid atau sudah berakhir"})
			return
		}
		c.Set(userKey, user)
		c.Next()
	}
}

// CurrentUser mengambil user yang sudah diautentikasi dari konteks.
func CurrentUser(c *gin.Context) *models.User {
	if v, ok := c.Get(userKey); ok {
		if u, ok := v.(*models.User); ok {
			return u
		}
	}
	return nil
}
