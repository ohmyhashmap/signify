package services

import (
	"context"
	"strings"
	"time"
	"unicode/utf8"

	"signify/backend/internal/models"
	"signify/backend/internal/repositories"
	"signify/backend/internal/textutil"
)

var (
	allowedActions = map[string]bool{
		"KEY_GENERATED": true, "KEY_PUBLISHED": true, "KEY_REVOKED": true, "DOC_SIGNED": true,
		"DOC_VERIFIED": true, "VERIFY_FAILED": true, "LOGIN": true, "LOGOUT": true,
	}
	allowedActivityStatus = map[string]bool{"SUCCESS": true, "FAILED": true}
)

type ActivityQueryStore interface {
	List(ctx context.Context, f repositories.ActivityFilter) ([]models.Activity, int, error)
}

type StatsStore interface {
	ForUser(ctx context.Context, userID string) (models.DashboardStats, error)
}

type ActivityService struct {
	store  ActivityQueryStore
	stats  StatsStore
	logger ActivityStore
}

func NewActivityService(store ActivityQueryStore, stats StatsStore, logger ActivityStore) *ActivityService {
	return &ActivityService{store: store, stats: stats, logger: logger}
}

type ActivityQuery struct {
	Action, Status, Query string
	From, To              string // RFC 3339; To eksklusif
	Page, Limit           int
}

func optional(s string) *string {
	if s = strings.TrimSpace(s); s == "" {
		return nil
	}
	return &s
}

func parseTime(s, field string) (*time.Time, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return nil, &ValidationError{"Format tanggal " + field + " tidak valid"}
	}
	return &t, nil
}

// List mengembalikan riwayat aktivitas milik user dengan filter tervalidasi.
func (s *ActivityService) List(ctx context.Context, userID string, q ActivityQuery) ([]models.Activity, int, int, int, error) {
	f := repositories.ActivityFilter{UserID: userID, Action: optional(q.Action), Status: optional(q.Status), Query: optional(q.Query)}
	if f.Action != nil && !allowedActions[*f.Action] {
		return nil, 0, 0, 0, &ValidationError{"Jenis aktivitas tidak dikenal"}
	}
	if f.Status != nil && !allowedActivityStatus[*f.Status] {
		return nil, 0, 0, 0, &ValidationError{"Status tidak dikenal"}
	}
	if f.Query != nil && utf8.RuneCountInString(*f.Query) > 100 {
		return nil, 0, 0, 0, &ValidationError{"Kata kunci terlalu panjang"}
	}
	var err error
	if f.From, err = parseTime(q.From, "awal"); err != nil {
		return nil, 0, 0, 0, err
	}
	if f.To, err = parseTime(q.To, "akhir"); err != nil {
		return nil, 0, 0, 0, err
	}
	page := textutil.Clamp(q.Page, 1, 1_000_000, 1)
	limit := textutil.Clamp(q.Limit, 1, 100, 20)
	f.Limit, f.Offset = limit, (page-1)*limit

	items, total, err := s.store.List(ctx, f)
	return items, total, page, limit, err
}

// ReportClientEvent: browser melaporkan event yang hanya diketahui sisi klien.
// Hanya KEY_GENERATED yang diizinkan; event lain selalu dicatat server dari tindakan yang diverifikasinya.
func (s *ActivityService) ReportClientEvent(ctx context.Context, userID, action, ip string) error {
	if action != "KEY_GENERATED" {
		return &ValidationError{"Event ini tidak boleh dilaporkan dari klien"}
	}
	return s.logger.Log(ctx, userID, action, "SUCCESS", ip)
}

type Dashboard struct {
	Stats  models.DashboardStats
	Recent []models.Activity
}

func (s *ActivityService) Dashboard(ctx context.Context, userID string) (*Dashboard, error) {
	stats, err := s.stats.ForUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	recent, _, err := s.store.List(ctx, repositories.ActivityFilter{UserID: userID, Limit: 5})
	if err != nil {
		return nil, err
	}
	return &Dashboard{Stats: stats, Recent: recent}, nil
}
