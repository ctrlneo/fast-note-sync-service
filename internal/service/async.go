package service

import (
	"context"

	"github.com/haierkeys/fast-note-sync-service/internal/events"
)

// dispatchAsync runs fn through the managed dispatcher when configured,
// falling back to a detached goroutine only in isolated tests where dispatcher is nil.
func dispatchAsync(d *events.Dispatcher, name string, fn func(ctx context.Context)) {
	if fn == nil {
		return
	}
	if d != nil {
		d.Go(name, fn)
		return
	}
	go fn(context.Background())
}

// publishVaultChanged emits a vault mutation event when a dispatcher is configured.
func publishVaultChanged(d *events.Dispatcher, ev events.VaultChangedEvent) {
	if d != nil {
		d.PublishVaultChanged(ev)
	}
}
