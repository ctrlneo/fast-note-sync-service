package websocket_router

import (
	"context"
	"encoding/binary"
	"path/filepath"
	"testing"

	"github.com/haierkeys/fast-note-sync-service/internal/app"
	pb "github.com/haierkeys/fast-note-sync-service/internal/proto/v1"
	pkgapp "github.com/haierkeys/fast-note-sync-service/pkg/app"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"
)

func TestCheckVaultAccess_ProtobufAndJSONEnforceAllowlist(t *testing.T) {
	allowedPayload, err := proto.Marshal(&pb.NoteModifyOrCreateRequest{Vault: "public", Path: "a.md"})
	require.NoError(t, err)
	deniedPayload, err := proto.Marshal(&pb.NoteModifyOrCreateRequest{Vault: "private", Path: "secret.md"})
	require.NoError(t, err)

	// Protobuf vault extractor returns exact vault for valid payloads
	v, hasVault, err := ExtractVaultFromProtobuf(NoteReceiveModify, allowedPayload)
	require.NoError(t, err)
	assert.True(t, hasVault)
	assert.Equal(t, "public", v)

	v, hasVault, err = ExtractVaultFromProtobuf(NoteReceiveModify, deniedPayload)
	require.NoError(t, err)
	assert.True(t, hasVault)
	assert.Equal(t, "private", v)

	// Malformed protobuf returns error (fail-closed)
	_, _, err = ExtractVaultFromProtobuf(NoteReceiveModify, []byte{0xff, 0xff, 0xff, 0xff})
	assert.Error(t, err)

	// JSON checkVaultAccess allows matching vault, rejects disallowed vault and malformed payload (fail-closed)
	client := &pkgapp.WebsocketClient{
		User:   &pkgapp.UserEntity{UID: 1},
		Vaults: "public",
		Scope:  "p:ws c:* f:*",
	}
	assert.True(t, checkVaultAccess(client, &pkgapp.WebSocketMessage{
		Type: NoteReceiveModify,
		Data: []byte(`{"vault":"public","path":"a.md"}`),
	}, zap.NewNop()))
	assert.False(t, checkVaultAccess(client, &pkgapp.WebSocketMessage{
		Type: NoteReceiveModify,
		Data: []byte(`{"vault":"private","path":"secret.md"}`),
	}, zap.NewNop()))
	assert.False(t, checkVaultAccess(client, &pkgapp.WebSocketMessage{
		Type: NoteReceiveModify,
		Data: []byte(`{malformed-json`),
	}, zap.NewNop()))
}

func TestSyncDownloadCache_IsolatesByOwnerUIDAndVault(t *testing.T) {
	ownerClient := &pkgapp.WebsocketClient{
		User:    &pkgapp.UserEntity{UID: 101},
		TraceID: "trace-shared",
		Vaults:  "vault-a",
	}
	otherUserClient := &pkgapp.WebsocketClient{
		User:    &pkgapp.UserEntity{UID: 202},
		TraceID: "trace-shared",
		Vaults:  "vault-a",
	}
	restrictedSameUserClient := &pkgapp.WebsocketClient{
		User:    &pkgapp.UserEntity{UID: 101},
		TraceID: "trace-shared",
		Vaults:  "vault-b",
	}

	entry := &syncDownloadEntry{
		Context:  "ctx-sec-1",
		TypeName: "note",
		Vault:    "vault-a",
		PageSize: 10,
	}
	syncDownloadStoreForClient(ownerClient, "ctx-sec-1", "note", entry)
	defer syncDownloadCacheMap.Delete(entry.CacheKey)

	// Owner with allowed vault retrieves entry
	got, ok := syncDownloadGetForClient(ownerClient, "ctx-sec-1", "note")
	assert.True(t, ok)
	assert.Equal(t, entry, got)

	// Different user with guessed context/traceID cannot retrieve entry
	_, ok = syncDownloadGetForClient(otherUserClient, "ctx-sec-1", "note")
	assert.False(t, ok)

	// Same user with different vault allowlist cannot retrieve entry
	_, ok = syncDownloadGetForClient(restrictedSameUserClient, "ctx-sec-1", "note")
	assert.False(t, ok)

	// Unauthenticated client cannot retrieve entry
	_, ok = syncDownloadGetForClient(&pkgapp.WebsocketClient{TraceID: "trace-shared"}, "ctx-sec-1", "note")
	assert.False(t, ok)
}

func TestSyncBatchClientContext_IsolatesByUserAndTrace(t *testing.T) {
	c1 := &pkgapp.WebsocketClient{User: &pkgapp.UserEntity{UID: 1}, TraceID: "t1"}
	c2 := &pkgapp.WebsocketClient{User: &pkgapp.UserEntity{UID: 2}, TraceID: "t1"}
	c3 := &pkgapp.WebsocketClient{User: &pkgapp.UserEntity{UID: 1}, TraceID: "t2"}

	k1 := syncBatchClientContext(c1, "main", "ctx")
	k2 := syncBatchClientContext(c2, "main", "ctx")
	k3 := syncBatchClientContext(c3, "main", "ctx")

	assert.NotEqual(t, k1, k2)
	assert.NotEqual(t, k1, k3)
	assert.NotEqual(t, k2, k3)
}

func TestFileUploadChunkBinary_RejectsUnauthenticatedWithoutPanic(t *testing.T) {
	testApp := app.NewTestApp(&app.Services{})
	h := NewFileWSHandler(testApp)
	unauthClient := &pkgapp.WebsocketClient{TraceID: "anon-trace"}

	assert.NotPanics(t, func() {
		h.FileUploadChunkBinary(unauthClient, []byte("00fake-session-chunk-data"))
	})
}

func TestTriggerRePush_DoesNotLeakContentWithoutReadPermission(t *testing.T) {
	testApp := app.NewTestApp(&app.Services{})
	wss := pkgapp.NewWebsocketServer(pkgapp.WSConfig{}, testApp)

	rePushCalled := false
	wss.Use(NoteReceiveRePush, func(c *pkgapp.WebsocketClient, msg *pkgapp.WebSocketMessage) {
		rePushCalled = true
	})

	// Client with ONLY file_r (no note_r, no note_w) must NOT receive compensating NoteReceiveRePush
	noNoteReadClient := &pkgapp.WebsocketClient{
		Server: wss,
		User:   &pkgapp.UserEntity{UID: 1},
		Scope:  "p:ws c:* f:file_r",
	}
	triggerRePush(noNoteReadClient, &pkgapp.WebSocketMessage{
		Type: NoteReceiveModify,
		Data: []byte(`{"vault":"main","path":"secret.md"}`),
	}, "note_w", zap.NewNop())
	assert.False(t, rePushCalled, "triggerRePush must skip RePush when client lacks read permission")

	// Read-only client WITH note_r still gets normal compensating RePush rollback
	readOnlyNoteClient := &pkgapp.WebsocketClient{
		Server: wss,
		User:   &pkgapp.UserEntity{UID: 1},
		Scope:  "p:ws c:* f:note_r",
	}
	triggerRePush(readOnlyNoteClient, &pkgapp.WebSocketMessage{
		Type: NoteReceiveModify,
		Data: []byte(`{"vault":"main","path":"ok.md"}`),
	}, "note_w", zap.NewNop())
	assert.True(t, rePushCalled, "read-only client with note_r should still receive rollback RePush")
}

func TestUploadSessions_EnforceVaultAllowlistAndIsolation(t *testing.T) {
	testApp := app.NewTestApp(&app.Services{})
	wss := pkgapp.NewWebsocketServer(pkgapp.WSConfig{}, testApp)
	h := NewFileWSHandler(testApp)

	sessionID := "12345678-1234-1234-1234-123456789012" // 36-byte UUID
	savePathA := filepath.Join(t.TempDir(), "vault_a.tmp")
	sessA := &FileUploadBinaryChunkSession{
		ID:             sessionID,
		Vault:          "vault-a",
		Path:           "assets/pic.png",
		PathHash:       "same-hash",
		ChunkSize:      1024,
		TotalChunks:    2,
		SavePath:       savePathA,
		uploadedChunks: make(map[uint32]struct{}),
	}
	sessB := &FileUploadBinaryChunkSession{
		ID:             "87654321-4321-4321-4321-210987654321",
		Vault:          "vault-b",
		Path:           "assets/pic.png",
		PathHash:       "same-hash",
		ChunkSize:      1024,
		TotalChunks:    2,
		uploadedChunks: make(map[uint32]struct{}),
	}
	wss.SetSession("1", sessA.ID, sessA)
	wss.SetSession("1", sessB.ID, sessB)

	// 1. Vault-scoped lookup and cleanup isolate same pathHash across distinct vaults
	assert.Equal(t, sessA, wss.GetSessionByVaultPathHash("1", "vault-a", "same-hash"))
	assert.Equal(t, sessB, wss.GetSessionByVaultPathHash("1", "vault-b", "same-hash"))
	wss.CleanSessionsByVaultPathHash("1", "vault-b", "same-hash")
	assert.Nil(t, wss.GetSession("1", sessB.ID), "vault-b session should be cleaned")
	assert.NotNil(t, wss.GetSession("1", sessA.ID), "vault-a session must remain untouched")

	// 2. Narrowed token (only vault-b allowed) cannot resume/write chunks into vault-a's session
	user := &pkgapp.UserEntity{UID: 1}
	user.ID = "1"
	narrowClient := &pkgapp.WebsocketClient{
		Server: wss,
		WsCtx:  context.Background(),
		User:   user,
		Vaults: "vault-b",
		Scope:  "p:ws c:* f:file_w",
	}
	payload := make([]byte, 40+5)
	copy(payload[:36], sessionID)
	binary.BigEndian.PutUint32(payload[36:40], 0)
	copy(payload[40:], []byte("hello"))

	h.FileUploadChunkBinary(narrowClient, payload)
	assert.Empty(t, sessA.uploadedChunks, "chunk from vault-b-only token must not write into vault-a session")
	assert.NoFileExists(t, savePathA, "disallowed vault must not even create temp file on disk")
}
