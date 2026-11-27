// Package events provides an in-process domain event bus and managed async task dispatcher.
// Package events 提供进程内领域事件总线与托管异步任务执行器。
package events

import (
	"context"
	"sync"
	"time"

	"github.com/haierkeys/fast-note-sync-service/pkg/workerpool"
	"go.uber.org/zap"
)

// VaultChangeKind identifies which resource class mutated inside a vault.
type VaultChangeKind string

const (
	ChangeNote   VaultChangeKind = "note"
	ChangeFile   VaultChangeKind = "file"
	ChangeFolder VaultChangeKind = "folder"
)

// VaultChangedEvent is emitted whenever a note, file, or folder in a vault changes.
type VaultChangedEvent struct {
	UID            int64
	VaultID        int64
	Kind           VaultChangeKind
	TriggerGitSync bool
}

// VaultChangedHandler handles a VaultChangedEvent asynchronously.
type VaultChangedHandler func(ctx context.Context, ev VaultChangedEvent)

// Dispatcher manages background side-effect execution, debounced timers, and domain event fan-out
// with lifecycle tracking integrated into graceful shutdown.
// Dispatcher 统一管理后台副作用执行、防抖定时任务与领域事件分发，并纳入应用优雅停机生命周期。
type Dispatcher struct {
	pool   *workerpool.Pool
	logger *zap.Logger

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu            sync.RWMutex
	closed        bool
	vaultHandlers []VaultChangedHandler
	timers        map[string]*time.Timer
}

// NewDispatcher creates a Dispatcher backed by an optional worker pool.
// If pool is nil, tasks execute in tracked goroutines with panic recovery.
func NewDispatcher(pool *workerpool.Pool, logger *zap.Logger) *Dispatcher {
	if logger == nil {
		logger = zap.NewNop()
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Dispatcher{
		pool:   pool,
		logger: logger,
		ctx:    ctx,
		cancel: cancel,
		timers: make(map[string]*time.Timer),
	}
}

// SubscribeVaultChanged registers a handler for vault mutation events.
func (d *Dispatcher) SubscribeVaultChanged(handler VaultChangedHandler) {
	if d == nil || handler == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	d.vaultHandlers = append(d.vaultHandlers, handler)
}

// PublishVaultChanged dispatches ev to all registered handlers asynchronously.
func (d *Dispatcher) PublishVaultChanged(ev VaultChangedEvent) {
	if d == nil {
		return
	}
	d.mu.RLock()
	if d.closed || len(d.vaultHandlers) == 0 {
		d.mu.RUnlock()
		return
	}
	handlers := make([]VaultChangedHandler, len(d.vaultHandlers))
	copy(handlers, d.vaultHandlers)
	d.mu.RUnlock()

	for _, h := range handlers {
		handler := h
		d.Go("event.vault_changed", func(ctx context.Context) {
			handler(ctx, ev)
		})
	}
}

// Go submits a background task with panic recovery and shutdown tracking.
// Tasks submitted after Shutdown are silently dropped.
func (d *Dispatcher) Go(name string, fn func(ctx context.Context)) {
	if d == nil || fn == nil {
		return
	}
	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return
	}
	d.wg.Add(1)
	d.mu.RUnlock()

	d.runTracked(name, fn)
}

// Debounce schedules fn to run after delay for the given key, replacing any pending timer for that key.
// Pending timers are cancelled automatically during Shutdown.
func (d *Dispatcher) Debounce(key string, delay time.Duration, name string, fn func(ctx context.Context)) {
	if d == nil || fn == nil {
		return
	}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	if prev, ok := d.timers[key]; ok {
		prev.Stop()
	}
	var timer *time.Timer
	timer = time.AfterFunc(delay, func() {
		d.mu.Lock()
		if cur, ok := d.timers[key]; ok && cur == timer {
			delete(d.timers, key)
		}
		if d.closed {
			d.mu.Unlock()
			return
		}
		d.wg.Add(1)
		d.mu.Unlock()

		d.runTracked(name, fn)
	})
	d.timers[key] = timer
	d.mu.Unlock()
}

// runTracked executes fn assuming d.wg.Add(1) has already been called.
func (d *Dispatcher) runTracked(name string, fn func(ctx context.Context)) {
	run := func() {
		defer d.wg.Done()
		defer func() {
			if r := recover(); r != nil {
				d.logger.Error("dispatcher background task panicked",
					zap.String("task", name),
					zap.Any("panic", r),
					zap.Stack("stack"))
			}
		}()
		fn(d.ctx)
	}

	if d.pool != nil {
		if err := d.pool.SubmitAsync(d.ctx, func(context.Context) error {
			run()
			return nil
		}); err == nil {
			return
		}
	}
	go run()
}

// Shutdown stops accepting new tasks, cancels all pending debounced timers,
// and waits for all in-flight tasks to finish (or until ctx expires).
// Note: d.cancel() is invoked only after waiting finishes so workerpool.Pool
// does not skip queued tasks before they call wg.Done().
func (d *Dispatcher) Shutdown(ctx context.Context) error {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	for k, t := range d.timers {
		t.Stop()
		delete(d.timers, k)
	}
	d.mu.Unlock()

	if ctx == nil {
		ctx = context.Background()
	}

	done := make(chan struct{})
	go func() {
		d.wg.Wait()
		close(done)
	}()

	var err error
	select {
	case <-done:
	case <-ctx.Done():
		err = ctx.Err()
	}
	d.cancel()
	return err
}
