package limiter

import (
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
)

func TestMethodLimiter_NormalizesPathAndIsolatesByIP(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ml := NewMethodLimiter().AddBuckets(BucketRule{
		Key:          "/api/user/login",
		PerClient:    true,
		FillInterval: time.Minute,
		Capacity:     2,
		Quantum:      2,
	})

	newCtx := func(rawTarget, remoteAddr string) *gin.Context {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		req := httptest.NewRequest("POST", rawTarget, nil)
		req.RemoteAddr = remoteAddr
		c.Request = req
		return c
	}

	// Normal path, URL-encoded path, and double-slash path must all share the same bucket for the same IP
	c1 := newCtx("/api/user/login", "203.0.113.10:1234")
	c2 := newCtx("/api/user/%6cogin", "203.0.113.10:1235")
	c3 := newCtx("//api/user/login?foo=bar", "203.0.113.10:1236")

	assert.Equal(t, ml.Key(c1), ml.Key(c2))
	assert.Equal(t, ml.Key(c1), ml.Key(c3))

	b1, ok := ml.GetBucket(ml.Key(c1))
	assert.True(t, ok)
	assert.Equal(t, int64(1), b1.TakeAvailable(1))

	b2, ok := ml.GetBucket(ml.Key(c2))
	assert.True(t, ok)
	assert.Equal(t, int64(1), b2.TakeAvailable(1))

	// 3rd attempt from same IP via double-slash bypass must be rate-limited
	b3, ok := ml.GetBucket(ml.Key(c3))
	assert.True(t, ok)
	assert.Equal(t, int64(0), b3.TakeAvailable(1))

	// Different IP gets an independent bucket
	cOther := newCtx("/api/user/login", "203.0.113.20:5555")
	assert.NotEqual(t, ml.Key(c1), ml.Key(cOther))
	bOther, ok := ml.GetBucket(ml.Key(cOther))
	assert.True(t, ok)
	assert.Equal(t, int64(1), bOther.TakeAvailable(1))
}
