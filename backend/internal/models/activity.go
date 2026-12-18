package models

import "time"

type Activity struct {
	ID          string
	Action      string
	Status      string
	RefFilename *string
	CreatedAt   time.Time
}

type DashboardStats struct {
	DocumentsSigned      int64
	VerificationsValid   int64
	VerificationsInvalid int64
	PublicKeys           int64
	ActiveKeys           int64
}
