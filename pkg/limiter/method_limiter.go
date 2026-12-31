package limiter

import (
	"container/list"
	"net"
	stdpath "path"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/juju/ratelimit"
)

type MethodLimiter struct {
	*Limiter
	mu      sync.Mutex
	rules   map[string]BucketRule
	clients map[string]*list.Element
	order   *list.List
}

type clientBucket struct {
	key      string
	bucket   *ratelimit.Bucket
	lastUsed time.Time
}

const maxClientBuckets = 4096
const clientBucketIdle = 10 * time.Minute

func NewMethodLimiter() Face {
	l := &Limiter{limiterBuckets: make(map[string]*ratelimit.Bucket)}
	return &MethodLimiter{
		Limiter: l,
		rules:   make(map[string]BucketRule),
		clients: make(map[string]*list.Element),
		order:   list.New(),
	}
}

func (l *MethodLimiter) Key(c *gin.Context) string {
	// Match the route Gin actually dispatched (including URL-encoded aliases),
	// falling back to cleaned URL.Path so duplicate slashes cannot bypass limits.
	p := c.FullPath()
	if p == "" {
		raw := c.Request.URL.Path
		if raw == "" {
			raw = "/"
		}
		p = stdpath.Clean(raw)
	}
	l.mu.Lock()
	perClient := l.rules[p].PerClient
	l.mu.Unlock()
	if perClient {
		return p + "\x00" + clientKey(c.ClientIP())
	}
	return p
}

// clientKey returns the per-client rate-limit key: IPv4 by host address,
// IPv6 aggregated by /64 prefix to prevent rotation bypass within an allocation.
func clientKey(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed == nil || parsed.To4() != nil {
		return ip
	}
	return parsed.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

func (l *MethodLimiter) GetBucket(key string) (*ratelimit.Bucket, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	p, _, perClient := strings.Cut(key, "\x00")
	if perClient {
		rule, ok := l.rules[p]
		if !ok || !rule.PerClient {
			return nil, false
		}
		now := time.Now()
		for oldest := l.order.Back(); oldest != nil && now.Sub(oldest.Value.(*clientBucket).lastUsed) > clientBucketIdle; oldest = l.order.Back() {
			delete(l.clients, oldest.Value.(*clientBucket).key)
			l.order.Remove(oldest)
		}
		if element, ok := l.clients[key]; ok {
			entry := element.Value.(*clientBucket)
			entry.lastUsed = now
			l.order.MoveToFront(element)
			return entry.bucket, true
		}
		if l.order.Len() >= maxClientBuckets {
			oldest := l.order.Back()
			delete(l.clients, oldest.Value.(*clientBucket).key)
			l.order.Remove(oldest)
		}
		entry := &clientBucket{key: key, bucket: ratelimit.NewBucketWithQuantum(rule.FillInterval, rule.Capacity, rule.Quantum), lastUsed: now}
		l.clients[key] = l.order.PushFront(entry)
		return entry.bucket, true
	}
	bucket, ok := l.limiterBuckets[key]
	return bucket, ok
}

func (l *MethodLimiter) AddBuckets(rules ...BucketRule) Face {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, rule := range rules {
		normalized := stdpath.Clean(rule.Key)
		rule.Key = normalized
		if _, ok := l.limiterBuckets[normalized]; !ok {
			l.rules[normalized] = rule
			bucket := ratelimit.NewBucketWithQuantum(
				rule.FillInterval,
				rule.Capacity,
				rule.Quantum,
			)
			l.limiterBuckets[normalized] = bucket
		}
	}

	return l
}
