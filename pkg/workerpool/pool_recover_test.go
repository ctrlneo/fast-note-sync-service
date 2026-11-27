package workerpool

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestPool_RecoversFromTaskPanic(t *testing.T) {
	pool := New(&Config{MaxWorkers: 2, QueueSize: 8}, zap.NewNop())
	defer func() { _ = pool.Shutdown(context.Background()) }()

	var ranAfterPanic atomic.Bool
	done := make(chan struct{})

	err := pool.Submit(context.Background(), func(ctx context.Context) error {
		panic("simulated nil deref in worker task")
	})
	assert.ErrorContains(t, err, "panicked")

	err = pool.Submit(context.Background(), func(ctx context.Context) error {
		ranAfterPanic.Store(true)
		close(done)
		return nil
	})
	require.NoError(t, err)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("worker pool stopped processing tasks after panic")
	}
	assert.True(t, ranAfterPanic.Load())
}
