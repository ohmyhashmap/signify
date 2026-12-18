// Package routes merakit router, middleware, dan handler.
package routes

import (
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"

	"signify/backend/config"
	"signify/backend/internal/handlers"
	"signify/backend/internal/middleware"
	"signify/backend/internal/repositories"
	"signify/backend/internal/services"
)

func New(cfg *config.Config, db *pgxpool.Pool) (*gin.Engine, error) {
	if cfg.IsProduction() {
		gin.SetMode(gin.ReleaseMode)
	}
	r := gin.New()
	r.Use(gin.Recovery(), gin.Logger())
	_ = r.SetTrustedProxies(nil) // jangan percaya X-Forwarded-For sembarangan (atur ulang saat deploy)

	r.Use(middleware.SecureHeaders(cfg.IsProduction()))
	r.Use(cors.New(cors.Config{
		AllowOrigins:     cfg.AllowedOrigins,
		AllowMethods:     []string{"GET", "POST", "DELETE", "OPTIONS"},
		AllowHeaders:     []string{"Content-Type", middleware.CSRFHeader},
		AllowCredentials: true,
		MaxAge:           12 * time.Hour,
	}))

	authSvc, err := services.NewAuthService(
		repositories.NewUserRepository(db),
		repositories.NewActivityRepository(db),
		cfg.JWTSecret, cfg.TokenTTL,
	)
	if err != nil {
		return nil, err
	}
	auth := handlers.NewAuthHandler(authSvc, handlers.CookieSettings{
		Secure: cfg.CookieSecure(), SameSite: cfg.CookieSameSite, MaxAge: cfg.TokenTTL,
	})

	keySvc := services.NewKeyService(
		repositories.NewPublicKeyRepository(db),
		repositories.NewActivityRepository(db),
	)
	keyHandler := handlers.NewKeyHandler(keySvc)

	docHandler := handlers.NewDocumentHandler(services.NewDocumentService(
		repositories.NewDocumentRepository(db),
		repositories.NewPublicKeyRepository(db),
		repositories.NewActivityRepository(db),
	))

	verifyHandler := handlers.NewVerificationHandler(services.NewVerificationService(
		repositories.NewVerificationRepository(db),
		repositories.NewPublicKeyRepository(db),
		repositories.NewActivityRepository(db),
	))

	activityHandler := handlers.NewActivityHandler(services.NewActivityService(
		repositories.NewActivityRepository(db),
		repositories.NewStatsRepository(db),
		repositories.NewActivityRepository(db),
	))

	api := r.Group("/api", middleware.BodyLimit(1<<20))
	api.GET("/health", handlers.NewHealthHandler(db).Get)
	api.GET("/auth/csrf", auth.CSRF)

	// Login/register: dibatasi ~5 percobaan per menit per IP + wajib token CSRF.
	public := api.Group("/auth", middleware.RateLimit(5.0/60.0, 5), middleware.CSRF())
	public.POST("/register", auth.Register)
	public.POST("/login", auth.Login)

	// Endpoint terproteksi: wajib sesi valid + token CSRF.
	protected := api.Group("/auth", middleware.RequireAuth(authSvc), middleware.CSRF())
	protected.POST("/logout", auth.Logout)
	protected.GET("/me", auth.Me)

	// Public key (milik sendiri atau direktori): wajib sesi + CSRF, dibatasi ~2 request/detik.
	keys := api.Group("/public-keys", middleware.RequireAuth(authSvc), middleware.CSRF(), middleware.RateLimit(2, 20))
	keys.GET("/challenge", keyHandler.Challenge)
	keys.POST("", keyHandler.Publish)
	keys.GET("", keyHandler.List)
	keys.DELETE("/:id", keyHandler.Revoke)

	// Metadata dokumen yang ditandatangani (tanpa isi dokumen).
	docs := api.Group("/documents", middleware.RequireAuth(authSvc), middleware.CSRF(), middleware.RateLimit(0.5, 10))
	docs.POST("/metadata", docHandler.RecordSigned)

	// Riwayat verifikasi (laporan dari browser). Verifikasi itu sendiri tidak membutuhkan login.
	verifs := api.Group("/verifications", middleware.RequireAuth(authSvc), middleware.CSRF(), middleware.RateLimit(0.5, 10))
	verifs.POST("", verifyHandler.Record)

	// Dashboard dan riwayat aktivitas milik user yang sedang login.
	own := api.Group("", middleware.RequireAuth(authSvc), middleware.CSRF(), middleware.RateLimit(2, 20))
	own.GET("/dashboard", activityHandler.Dashboard)
	own.GET("/activities", activityHandler.List)
	own.POST("/activities", activityHandler.ReportEvent)

	return r, nil
}
