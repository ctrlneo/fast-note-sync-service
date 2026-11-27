package oidc

import (
	"sync"
	"time"
)

type State struct {
	ProviderID   string
	State        string
	Nonce        string
	CodeVerifier string
	RedirectTo   string
	CreatedAt    time.Time
}

type StateStore struct {
	mu     sync.Mutex
	ttl    time.Duration
	states map[string]State
}

func NewStateStore(ttl time.Duration) *StateStore {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return &StateStore{
		ttl:    ttl,
		states: make(map[string]State),
	}
}

const maxOIDCStates = 1024

func (s *StateStore) Save(state State) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	if state.CreatedAt.IsZero() {
		state.CreatedAt = now
	}

	// Sweep expired entries to keep memory bounded under repeated /oidc/start requests
	// 清理过期条目，防止重复发起 /oidc/start 导致内存无限增长
	for k, existing := range s.states {
		if now.Sub(existing.CreatedAt) > s.ttl {
			delete(s.states, k)
		}
	}

	if len(s.states) >= maxOIDCStates {
		var oldestKey string
		var oldestTime time.Time
		for k, existing := range s.states {
			if oldestKey == "" || existing.CreatedAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = existing.CreatedAt
			}
		}
		if oldestKey != "" {
			delete(s.states, oldestKey)
		}
	}

	s.states[state.State] = state
}

func (s *StateStore) Consume(value string) (State, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	state, ok := s.states[value]
	if !ok {
		return State{}, false
	}
	delete(s.states, value)
	if time.Since(state.CreatedAt) > s.ttl {
		return State{}, false
	}
	return state, true
}
