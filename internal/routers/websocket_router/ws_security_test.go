package websocket_router

import (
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
