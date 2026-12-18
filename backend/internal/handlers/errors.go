package handlers

import (
	"errors"
	"log"
	"net/http"

	"github.com/gin-gonic/gin"

	"signify/backend/internal/repositories"
	"signify/backend/internal/services"
)

// respondError memetakan error domain ke status HTTP. Error tak dikenal dicatat
// di server dan tidak dibocorkan ke klien.
func respondError(c *gin.Context, err error) {
	var ve *services.ValidationError
	switch {
	case errors.As(err, &ve):
		c.JSON(http.StatusBadRequest, gin.H{"error": ve.Message})
	case errors.Is(err, repositories.ErrEmailTaken):
		c.JSON(http.StatusConflict, gin.H{"error": "Email sudah terdaftar"})
	case errors.Is(err, repositories.ErrKeyExists):
		c.JSON(http.StatusConflict, gin.H{"error": "Public key ini sudah dipublikasikan"})
	case errors.Is(err, repositories.ErrAlreadyRevoked):
		c.JSON(http.StatusConflict, gin.H{"error": "Public key sudah dicabut"})
	case errors.Is(err, repositories.ErrNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "Data tidak ditemukan"})
	case errors.Is(err, services.ErrInvalidCredentials):
		c.JSON(http.StatusUnauthorized, gin.H{"error": services.ErrInvalidCredentials.Error()})
	default:
		log.Printf("error internal: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Terjadi kesalahan pada server"})
	}
}
