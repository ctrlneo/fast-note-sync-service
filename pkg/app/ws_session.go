package app

import (
	"time"

	"go.uber.org/zap"
)

// SessionCleaner cleans up session resources when a session is evicted or disconnected.
type SessionCleaner interface {
	Cleanup()
}

// PathHashGetter identifies a binary chunk session by its target file path hash.
type PathHashGetter interface {
	GetPathHash() string
}

// VaultGetter identifies a binary chunk session by its target vault name.
type VaultGetter interface {
	GetVault() string
}

// SessionCreatedAtGetter exposes creation time for stale session eviction.
type SessionCreatedAtGetter interface {
	GetCreatedAt() time.Time
}

// SetSession sets global binary upload session.
func (w *WebsocketServer) SetSession(uid string, sessionID string, session any) {
	w.sessionsMu.Lock()
	defer w.sessionsMu.Unlock()
	if w.binaryChunkSessions[uid] == nil {
		w.binaryChunkSessions[uid] = make(map[string]any)
	}
	w.binaryChunkSessions[uid][sessionID] = session
}

// GetSession gets global binary upload session.
func (w *WebsocketServer) GetSession(uid string, sessionID string) any {
	w.sessionsMu.RLock()
	defer w.sessionsMu.RUnlock()
	if userSessions, ok := w.binaryChunkSessions[uid]; ok {
		return userSessions[sessionID]
	}
	return nil
}

// GetSessionByPathHash gets global binary upload session by path hash.
//
//go:noinline
func (w *WebsocketServer) GetSessionByPathHash(uid string, pathHash string) any {
	return w.GetSessionByVaultPathHash(uid, "", pathHash)
}

// GetSessionByVaultPathHash gets global binary upload session matching uid, vault, and pathHash.
// When vault is non-empty, the session must implement VaultGetter and match the exact vault.
func (w *WebsocketServer) GetSessionByVaultPathHash(uid, vault, pathHash string) any {
	w.sessionsMu.RLock()
	defer w.sessionsMu.RUnlock()
	if userSessions, ok := w.binaryChunkSessions[uid]; ok {
		for _, session := range userSessions {
			getter, ok := session.(PathHashGetter)
			if !ok || getter.GetPathHash() != pathHash {
				continue
			}
			if vault != "" {
				vGetter, ok := session.(VaultGetter)
				if !ok || vGetter.GetVault() != vault {
					continue
				}
			}
			return session
		}
	}
	return nil
}

// RemoveSession removes global binary upload session.
func (w *WebsocketServer) RemoveSession(uid string, sessionID string) {
	w.sessionsMu.Lock()
	defer w.sessionsMu.Unlock()
	if userSessions, ok := w.binaryChunkSessions[uid]; ok {
		delete(userSessions, sessionID)
		if len(userSessions) == 0 {
			delete(w.binaryChunkSessions, uid)
		}
	}
}

// CleanSessionsByPathHash cleans up existing sessions for a specific path hash of a user.
func (w *WebsocketServer) CleanSessionsByPathHash(uid string, pathHash string) {
	w.CleanSessionsByVaultPathHash(uid, "", pathHash)
}

// CleanSessionsByVaultPathHash cleans up existing sessions matching uid, vault, and pathHash.
func (w *WebsocketServer) CleanSessionsByVaultPathHash(uid, vault, pathHash string) {
	w.sessionsMu.Lock()
	defer w.sessionsMu.Unlock()

	userSessions, ok := w.binaryChunkSessions[uid]
	if !ok {
		return
	}

	var sessionIDsToRemove []string
	for sessionID, session := range userSessions {
		getter, ok := session.(PathHashGetter)
		if !ok || getter.GetPathHash() != pathHash {
			continue
		}
		if vault != "" {
			vGetter, ok := session.(VaultGetter)
			if !ok || vGetter.GetVault() != vault {
				continue
			}
		}
		sessionIDsToRemove = append(sessionIDsToRemove, sessionID)
	}

	for _, sessionID := range sessionIDsToRemove {
		session := userSessions[sessionID]
		delete(userSessions, sessionID)
		if cleaner, ok := session.(SessionCleaner); ok {
			go cleaner.Cleanup()
		}
	}

	if len(userSessions) == 0 {
		delete(w.binaryChunkSessions, uid)
	}
}

// cleanupStaleSessions removes BinaryChunkSessions older than maxAge for a given user.
func (w *WebsocketServer) cleanupStaleSessions(uid string, maxAge time.Duration) {
	w.sessionsMu.Lock()
	defer w.sessionsMu.Unlock()

	userSessions, ok := w.binaryChunkSessions[uid]
	if !ok {
		return
	}

	var staleIDs []string
	for sessionID, session := range userSessions {
		if getter, ok := session.(SessionCreatedAtGetter); ok {
			if time.Since(getter.GetCreatedAt()) > maxAge {
				staleIDs = append(staleIDs, sessionID)
			}
		}
	}

	for _, sessionID := range staleIDs {
		session := userSessions[sessionID]
		delete(userSessions, sessionID)
		if cleaner, ok := session.(SessionCleaner); ok {
			go cleaner.Cleanup()
		}
		log(LogInfo, "cleanupStaleSessions: removed stale session",
			zap.String("uid", uid),
			zap.String("sessionID", sessionID))
	}

	if len(userSessions) == 0 {
		delete(w.binaryChunkSessions, uid)
	}
}
