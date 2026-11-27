package limiter

import (
	"path"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/juju/ratelimit"
)

const (
	ipBucketIdleTTL = 15 * time.Minute
	ipBucketMaxKeys = 10000
)

type ipBucketEntry struct {
	bucket   *ratelimit.Bucket
	lastSeen time.Time
}

type MethodLimiter struct {
	*Limiter
	mu        *sync.Mutex
	rules     map[string]BucketRule
	ipBuckets map[string]*ipBucketEntry
}

func NewMethodLimiter() Face {
	l := &Limiter{limiterBuckets: make(map[string]*ratelimit.Bucket)}
	return MethodLimiter{
		Limiter:   l,
		mu:        &sync.Mutex{},
		rules:     make(map[string]BucketRule),
		ipBuckets: make(map[string]*ipBucketEntry),
	}
}

// Key builds a normalized route + client IP rate-limit key.
// Uses decoded and cleaned URL.Path so percent-encoding (e.g. /api/user/%6cogin),
// duplicate slashes, and trailing slashes cannot bypass rate limits.
func (l MethodLimiter) Key(c *gin.Context) string {
	p := c.Request.URL.Path
	if p == "" {
		p = "/"
	}
	cleaned := path.Clean(p)
	ip := c.ClientIP()
	if ip == "" {
		return cleaned
	}
	return cleaned + "|" + ip
}

func (l MethodLimiter) GetBucket(key string) (*ratelimit.Bucket, bool) {
	routeKey, _, hasIP := strings.Cut(key, "|")
	if !hasIP {
		bucket, ok := l.limiterBuckets[key]
		return bucket, ok
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	rule, ok := l.rules[routeKey]
	if !ok {
		return nil, false
	}

	now := time.Now()
	if entry, exists := l.ipBuckets[key]; exists {
		entry.lastSeen = now
		return entry.bucket, true
	}

	// Evict stale IP buckets when map grows large to bound memory usage.
	if len(l.ipBuckets) >= 1000 {
		for k, entry := range l.ipBuckets {
			if now.Sub(entry.lastSeen) > ipBucketIdleTTL {
				delete(l.ipBuckets, k)
			}
		}
	}
	if len(l.ipBuckets) >= ipBucketMaxKeys {
		var oldestKey string
		var oldestTime time.Time
		for k, entry := range l.ipBuckets {
			if oldestKey == "" || entry.lastSeen.Before(oldestTime) {
				oldestKey = k
				oldestTime = entry.lastSeen
			}
		}
		if oldestKey != "" {
			delete(l.ipBuckets, oldestKey)
		}
	}

	bucket := ratelimit.NewBucketWithQuantum(
		rule.FillInterval,
		rule.Capacity,
		rule.Quantum,
	)
	l.ipBuckets[key] = &ipBucketEntry{
		bucket:   bucket,
		lastSeen: now,
	}
	return bucket, true
}

func (l MethodLimiter) AddBuckets(rules ...BucketRule) Face {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, rule := range rules {
		normalized := path.Clean(rule.Key)
		rule.Key = normalized
		if _, ok := l.rules[normalized]; !ok {
			l.rules[normalized] = rule
			l.limiterBuckets[normalized] = ratelimit.NewBucketWithQuantum(
				rule.FillInterval,
				rule.Capacity,
				rule.Quantum,
			)
		}
	}

	return l
}
