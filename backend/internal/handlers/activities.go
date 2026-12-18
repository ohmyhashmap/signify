package handlers

import (
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"signify/backend/internal/middleware"
	"signify/backend/internal/models"
	"signify/backend/internal/services"
)

type ActivityHandler struct{ svc *services.ActivityService }

func NewActivityHandler(svc *services.ActivityService) *ActivityHandler {
	return &ActivityHandler{svc: svc}
}

type activityResponse struct {
	ID          string    `json:"id"`
	Action      string    `json:"action"`
	Status      string    `json:"status"`
	RefFilename *string   `json:"refFilename"`
	CreatedAt   time.Time `json:"createdAt"`
}

func toActivities(items []models.Activity) []activityResponse {
	out := make([]activityResponse, 0, len(items))
	for _, a := range items {
		out = append(out, activityResponse{ID: a.ID, Action: a.Action, Status: a.Status, RefFilename: a.RefFilename, CreatedAt: a.CreatedAt})
	}
	return out
}

// List: ?from= &to= (RFC 3339, to eksklusif) &action= &status= &q= (nama berkas) &page= &limit=
func (h *ActivityHandler) List(c *gin.Context) {
	user := middleware.CurrentUser(c)
	items, total, page, limit, err := h.svc.List(c.Request.Context(), user.ID, services.ActivityQuery{
		Action: c.Query("action"), Status: c.Query("status"), Query: c.Query("q"),
		From: c.Query("from"), To: c.Query("to"), Page: atoi(c.Query("page")), Limit: atoi(c.Query("limit")),
	})
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"activities": toActivities(items), "total": total, "page": page, "limit": limit})
}

type clientEventRequest struct {
	Action string `json:"action" binding:"required"`
}

// ReportEvent menerima laporan event yang hanya diketahui klien (mis. KEY_GENERATED).
func (h *ActivityHandler) ReportEvent(c *gin.Context) {
	var req clientEventRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Permintaan tidak valid"})
		return
	}
	user := middleware.CurrentUser(c)
	if err := h.svc.ReportClientEvent(c.Request.Context(), user.ID, req.Action, c.ClientIP()); err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusCreated, gin.H{"message": "ok"})
}

func (h *ActivityHandler) Dashboard(c *gin.Context) {
	user := middleware.CurrentUser(c)
	d, err := h.svc.Dashboard(c.Request.Context(), user.ID)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"stats": gin.H{
			"documentsSigned":      d.Stats.DocumentsSigned,
			"documentsVerified":    d.Stats.VerificationsValid + d.Stats.VerificationsInvalid,
			"publicKeys":           d.Stats.PublicKeys,
			"activeKeys":           d.Stats.ActiveKeys,
			"verificationsValid":   d.Stats.VerificationsValid,
			"verificationsInvalid": d.Stats.VerificationsInvalid,
		},
		"recent": toActivities(d.Recent),
	})
}
