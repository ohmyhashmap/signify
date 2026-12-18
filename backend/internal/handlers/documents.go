package handlers

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"signify/backend/internal/middleware"
	"signify/backend/internal/services"
)

type DocumentHandler struct{ svc *services.DocumentService }

func NewDocumentHandler(svc *services.DocumentService) *DocumentHandler {
	return &DocumentHandler{svc: svc}
}

type recordSignedRequest struct {
	Filename  string `json:"filename" binding:"required"`
	MimeType  string `json:"mimeType"`
	SizeBytes int64  `json:"sizeBytes" binding:"required"`
	Sha256    string `json:"sha256" binding:"required"`
	KeyID     string `json:"keyId" binding:"required"`
	R         string `json:"r" binding:"required"`
	S         string `json:"s" binding:"required"`
	SignedAt  string `json:"signedAt" binding:"required"`
}

// RecordSigned menerima metadata penandatanganan (tanpa isi dokumen).
func (h *DocumentHandler) RecordSigned(c *gin.Context) {
	var req recordSignedRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Permintaan tidak valid"})
		return
	}
	user := middleware.CurrentUser(c)
	id, err := h.svc.RecordSigned(c.Request.Context(), user.ID, services.RecordSignedInput{
		Filename: req.Filename, MimeType: req.MimeType, SizeBytes: req.SizeBytes, SHA256Hex: req.Sha256,
		KeyID: req.KeyID, RHex: req.R, SHex: req.S, SignedAt: req.SignedAt,
	}, c.ClientIP())
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"id": id})
}
