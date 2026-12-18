package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"signify/backend/internal/middleware"
	"signify/backend/internal/services"
)

type VerificationHandler struct{ svc *services.VerificationService }

func NewVerificationHandler(svc *services.VerificationService) *VerificationHandler {
	return &VerificationHandler{svc: svc}
}

type recordVerificationRequest struct {
	DocumentFilename string  `json:"documentFilename" binding:"required"`
	ComputedHash     *string `json:"computedHash"`
	ClaimedHash      *string `json:"claimedHash"`
	HashMatch        *bool   `json:"hashMatch"`
	EcdsaValid       *bool   `json:"ecdsaValid"`
	Result           string  `json:"result" binding:"required"`
	FailureReason    *string `json:"failureReason"`
	KeyID            *string `json:"keyId"`
}

// Record menerima laporan hasil verifikasi dari browser (tanpa dokumen).
func (h *VerificationHandler) Record(c *gin.Context) {
	var req recordVerificationRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Permintaan tidak valid"})
		return
	}
	user := middleware.CurrentUser(c)
	id, err := h.svc.Record(c.Request.Context(), user.ID, services.RecordVerificationInput{
		Filename: req.DocumentFilename, ComputedHash: req.ComputedHash, ClaimedHash: req.ClaimedHash,
		HashMatch: req.HashMatch, ECDSAValid: req.EcdsaValid, Result: req.Result,
		FailureReason: req.FailureReason, KeyID: req.KeyID,
	}, c.ClientIP())
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"id": id})
}
