package events

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/haierkeys/fast-note-sync-service/pkg/workerpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestDispatcher_GoAndPanicRecovery(t *testing.T) {
	pool := workerpool.New(&workerpool.Config{MaxWorkers: 4, QueueSize: 16}, zap.NewNop())
	defer pool.Shutdown(context.Background())

	d := NewDispatcher(pool, zap.NewNop())

	var completed atomic.Int32
	d.Go("panic-task", func(ctx context.Context) {
		panic("boom")
	})
	d.Go("normal-task", func(ctx context.Context) {
		completed.Add(1)
	})

	require.NoError(t, d.Shutdown(context.Background()))
	assert.Equal(t, int32(1), completed.Load())

	// Tasks submitted after Shutdown must be ignored.
	d.Go("after-shutdown", func(ctx context.Context) {
		completed.Add(1)
	})
	time.Sleep(20 * time.Millisecond)
	assert.Equal(t, int32(1), completed.Load())
}

func TestDispatcher_PublishVaultChangedFanOut(t *testing.T) {
	d := NewDispatcher(nil, zap.NewNop())

	var backupCalls atomic.Int32
	var gitCalls atomic.Int32

	d.SubscribeVaultChanged(func(ctx context.Context, ev VaultChangedEvent) {
		if ev.UID == 7 {
			backupCalls.Add(1)
		}
	})
	d.SubscribeVaultChanged(func(ctx context.Context, ev VaultChangedEvent) {
		if ev.TriggerGitSync && ev.VaultID == 9 {
			gitCalls.Add(1)
		}
	})

	d.PublishVaultChanged(VaultChangedEvent{UID: 7, VaultID: 9, Kind: ChangeNote, TriggerGitSync: true})
	d.PublishVaultChanged(VaultChangedEvent{UID: 7, VaultID: 9, Kind: ChangeFolder, TriggerGitSync: false})

	require.NoError(t, d.Shutdown(context.Background()))
	assert.Equal(t, int32(2), backupCalls.Load())
	assert.Equal(t, int32(1), gitCalls.Load())
}

func TestDispatcher_DebounceResetsAndCancelsOnShutdown(t *testing.T) {
	d := NewDispatcher(nil, zap.NewNop())

	var runs atomic.Int32
	for i := 0; i < 5; i++ {
		d.Debounce("key-a", 30*time.Millisecond, "debounced", func(ctx context.Context) {
			runs.Add(1)
		})
	}
	time.Sleep(80 * time.Millisecond)
	assert.Equal(t, int32(1), runs.Load())

	var cancelledRuns atomic.Int32
	d.Debounce("key-b", 5*time.Second, "cancelled-on-shutdown", func(ctx context.Context) {
		cancelledRuns.Add(1)
	})

	require.NoError(t, d.Shutdown(context.Background()))
	assert.Equal(t, int32(0), cancelledRuns.Load())
}

func TestDispatcher_ConcurrentGoAndShutdownRace(t *testing.T) {
	pool := workerpool.New(&workerpool.Config{MaxWorkers: 4, QueueSize: 64}, zap.NewNop())
	defer pool.Shutdown(context.Background())

	d := NewDispatcher(pool, zap.NewNop())

	var producers sync.WaitGroup
	for i := 0; i < 8; i++ {
		producers.Add(1)
		go func() {
			defer producers.Done()
			for j := 0; j < 50; j++ {
				d.Go("concurrent", func(ctx context.Context) {
					time.Sleep(time.Millisecond)
				})
				d.Debounce("k", 2*time.Millisecond, "deb", func(ctx context.Context) {})
			}
		}()
	}

	time.Sleep(5 * time.Millisecond)
	require.NoError(t, d.Shutdown(context.Background()))
	producers.Wait()
}
