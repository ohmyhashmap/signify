package middleware

import (
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/time/rate"
)

type visitor struct {
	limiter *rate.Limiter
	seen    time.Time
}

type ipLimiter struct {
	mu    sync.Mutex
	items map[string]*visitor
	rate  rate.Limit
	burst int
}

func (l *ipLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	v, ok := l.items[ip]
	if !ok {
		v = &visitor{limiter: rate.NewLimiter(l.rate, l.burst)}
		l.items[ip] = v
	}
	v.seen = time.Now()
	return v.limiter.Allow()
}

func (l *ipLimiter) cleanup() {
	for range time.Tick(5 * time.Minute) {
		l.mu.Lock()
		for ip, v := range l.items {
			if time.Since(v.seen) > 15*time.Minute {
				delete(l.items, ip)
			}
		}
		l.mu.Unlock()
	}
}

// RateLimit membatasi request per IP (anti brute-force). Disimpan di memori proses.
func RateLimit(r rate.Limit, burst int) gin.HandlerFunc {
	l := &ipLimiter{items: map[string]*visitor{}, rate: r, burst: burst}
	go l.cleanup()
	return func(c *gin.Context) {
		if !l.allow(c.ClientIP()) {
			c.AbortWithStatusJSON(http.StatusTooManyRequests,
				gin.H{"error": "Terlalu banyak percobaan. Coba lagi beberapa saat lagi."})
			return
		}
		c.Next()
	}
}
