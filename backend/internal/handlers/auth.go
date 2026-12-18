package handlers

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"signify/backend/internal/middleware"
	"signify/backend/internal/models"
	"signify/backend/internal/services"
)

type CookieSettings struct {
	Secure   bool
	SameSite http.SameSite
	MaxAge   time.Duration
}

type AuthHandler struct {
	svc     *services.AuthService
	cookies CookieSettings
}

func NewAuthHandler(svc *services.AuthService, cookies CookieSettings) *AuthHandler {
	return &AuthHandler{svc: svc, cookies: cookies}
}

type registerRequest struct {
	Email    string `json:"email" binding:"required"`
	FullName string `json:"fullName" binding:"required"`
	Password string `json:"password" binding:"required"`
}

type loginRequest struct {
	Email    string `json:"email" binding:"required"`
	Password string `json:"password" binding:"required"`
}

type userResponse struct {
	ID            string    `json:"id"`
	Email         string    `json:"email"`
	FullName      string    `json:"fullName"`
	EmailVerified bool      `json:"emailVerified"`
	CreatedAt     time.Time `json:"createdAt"`
}

// toUserResponse tidak pernah menyertakan password hash.
func toUserResponse(u *models.User) userResponse {
	return userResponse{ID: u.ID, Email: u.Email, FullName: u.FullName, EmailVerified: u.EmailVerified, CreatedAt: u.CreatedAt}
}

func (h *AuthHandler) setCookie(c *gin.Context, name, value string, maxAge int, httpOnly bool) {
	c.SetSameSite(h.cookies.SameSite)
	c.SetCookie(name, value, maxAge, "/", "", h.cookies.Secure, httpOnly)
}

func (h *AuthHandler) fail(c *gin.Context, err error) { respondError(c, err) }

// CSRF mengeluarkan token baru: dikirim sebagai cookie dan di body (untuk dikirim balik via header).
func (h *AuthHandler) CSRF(c *gin.Context) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		h.fail(c, err)
		return
	}
	token := hex.EncodeToString(buf)
	h.setCookie(c, middleware.CSRFCookie, token, int(h.cookies.MaxAge.Seconds()), false)
	c.JSON(http.StatusOK, gin.H{"csrfToken": token})
}

func (h *AuthHandler) Register(c *gin.Context) {
	var req registerRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Permintaan tidak valid"})
		return
	}
	user, err := h.svc.Register(c.Request.Context(), services.RegisterInput{
		Email: req.Email, FullName: req.FullName, Password: req.Password,
	})
	if err != nil {
		h.fail(c, err)
		return
	}
	c.JSON(http.StatusCreated, toUserResponse(user))
}

func (h *AuthHandler) Login(c *gin.Context) {
	var req loginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Permintaan tidak valid"})
		return
	}
	user, token, err := h.svc.Login(c.Request.Context(), req.Email, req.Password, c.ClientIP())
	if err != nil {
		h.fail(c, err)
		return
	}
	h.setCookie(c, middleware.SessionCookie, token, int(h.cookies.MaxAge.Seconds()), true) // httpOnly
	c.JSON(http.StatusOK, toUserResponse(user))
}

func (h *AuthHandler) Logout(c *gin.Context) {
	user := middleware.CurrentUser(c)
	if user == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Silakan login terlebih dahulu"})
		return
	}
	if err := h.svc.Logout(c.Request.Context(), user.ID, c.ClientIP()); err != nil {
		h.fail(c, err)
		return
	}
	h.setCookie(c, middleware.SessionCookie, "", -1, true)
	c.JSON(http.StatusOK, gin.H{"message": "ok"})
}

func (h *AuthHandler) Me(c *gin.Context) {
	user := middleware.CurrentUser(c)
	if user == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Silakan login terlebih dahulu"})
		return
	}
	c.JSON(http.StatusOK, toUserResponse(user))
}
