package handlers

import (
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"

	"signify/backend/internal/middleware"
	"signify/backend/internal/models"
	"signify/backend/internal/services"
	"signify/backend/internal/textutil"
)

type KeyHandler struct{ svc *services.KeyService }

func NewKeyHandler(svc *services.KeyService) *KeyHandler { return &KeyHandler{svc: svc} }

type publishRequest struct {
	PublicKeySpki string `json:"publicKeySpki" binding:"required"`
	Label         string `json:"label"`
	Nonce         string `json:"nonce" binding:"required"`
	Signature     string `json:"signature" binding:"required"`
}

type keyResponse struct {
	ID            string     `json:"id"`
	KeyID         string     `json:"keyId"`
	Label         string     `json:"label"`
	Algorithm     string     `json:"algorithm"`
	Curve         string     `json:"curve"`
	Status        string     `json:"status"`
	PublishedAt   time.Time  `json:"publishedAt"`
	RevokedAt     *time.Time `json:"revokedAt"`
	PublicKeySpki string     `json:"publicKeySpki"`
}

func toKeyResponse(k *models.PublicKey) keyResponse {
	return keyResponse{
		ID: k.ID, KeyID: k.KeyID, Label: k.Label, Algorithm: k.Algorithm, Curve: k.Curve,
		Status: k.Status, PublishedAt: k.PublishedAt, RevokedAt: k.RevokedAt, PublicKeySpki: k.SPKI,
	}
}

func (h *KeyHandler) Challenge(c *gin.Context) {
	user := middleware.CurrentUser(c)
	nonce, expires, err := h.svc.IssueChallenge(c.Request.Context(), user.ID)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"nonce": nonce, "expiresAt": expires})
}

func (h *KeyHandler) Publish(c *gin.Context) {
	var req publishRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Permintaan tidak valid"})
		return
	}
	user := middleware.CurrentUser(c)
	key, err := h.svc.Publish(c.Request.Context(), user.ID, services.PublishInput{
		SPKIBase64: req.PublicKeySpki, Label: req.Label, Nonce: req.Nonce, SignatureBase64: req.Signature,
	}, c.ClientIP())
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusCreated, toKeyResponse(key))
}

type directoryKeyResponse struct {
	keyResponse
	OwnerName     string `json:"ownerName"`
	OwnerEmail    string `json:"ownerEmail"` // selalu tersamar
	EmailVerified bool   `json:"emailVerified"`
	IsMine        bool   `json:"isMine"`
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

// List: ?scope=mine|all &status= &q= &page= &limit=. Alamat email pemilik selalu tersamar.
func (h *KeyHandler) List(c *gin.Context) {
	user := middleware.CurrentUser(c)
	keys, total, page, limit, err := h.svc.Search(c.Request.Context(), user.ID, services.KeySearchInput{
		Scope: c.Query("scope"), Status: c.Query("status"), Query: c.Query("q"),
		Page: atoi(c.Query("page")), Limit: atoi(c.Query("limit")),
	})
	if err != nil {
		respondError(c, err)
		return
	}
	out := make([]directoryKeyResponse, 0, len(keys))
	for i := range keys {
		k := &keys[i]
		out = append(out, directoryKeyResponse{
			keyResponse: toKeyResponse(&k.PublicKey), OwnerName: k.OwnerName,
			OwnerEmail: textutil.MaskEmail(k.OwnerEmail), EmailVerified: k.EmailVerified, IsMine: k.UserID == user.ID,
		})
	}
	c.JSON(http.StatusOK, gin.H{"keys": out, "total": total, "page": page, "limit": limit})
}

func (h *KeyHandler) Revoke(c *gin.Context) {
	user := middleware.CurrentUser(c)
	key, err := h.svc.Revoke(c.Request.Context(), user.ID, c.Param("id"), c.ClientIP())
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, toKeyResponse(key))
}
