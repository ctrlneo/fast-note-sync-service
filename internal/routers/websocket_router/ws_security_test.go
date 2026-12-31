package websocket_router

import (
	"context"
	"encoding/binary"
	"path/filepath"
	"testing"
	"time"

	"github.com/haierkeys/fast-note-sync-service/internal/app"
	pb "github.com/haierkeys/fast-note-sync-service/internal/proto/v1"
	servicemocks "github.com/haierkeys/fast-note-sync-service/internal/service/mocks"
	pkgapp "github.com/haierkeys/fast-note-sync-service/pkg/app"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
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

func TestCheckAuth_RejectsExpiredTokenOnActiveConnection(t *testing.T) {
	expiredClient := &pkgapp.WebsocketClient{
		User:           &pkgapp.UserEntity{UID: 1},
		TokenExpiredAt: time.Now().Add(-time.Minute),
	}
	assert.False(t, checkAuth(expiredClient, &pkgapp.WebSocketMessage{Type: NoteReceiveSync}, zap.NewNop()))

	activeClient := &pkgapp.WebsocketClient{
		User:           &pkgapp.UserEntity{UID: 1},
		TokenExpiredAt: time.Now().Add(time.Hour),
	}
	assert.True(t, checkAuth(activeClient, &pkgapp.WebSocketMessage{Type: NoteReceiveSync}, zap.NewNop()))
}

func TestCheckVaultAccess_UsesMessageProtobufFramingFlag(t *testing.T) {
	allowedPayload, err := proto.Marshal(&pb.NoteModifyOrCreateRequest{Vault: "public", Path: "a.md"})
	require.NoError(t, err)
	deniedPayload, err := proto.Marshal(&pb.NoteModifyOrCreateRequest{Vault: "private", Path: "secret.md"})
	require.NoError(t, err)

	// Simulate #542 auth window: UseProtobuf() is still false while inbound pb frame arrives
	client := &pkgapp.WebsocketClient{
		User:   &pkgapp.UserEntity{UID: 1},
		Vaults: "public",
		Scope:  "p:ws c:* f:*",
	}
	assert.True(t, checkVaultAccess(client, &pkgapp.WebSocketMessage{
		Type:       NoteReceiveModify,
		Data:       allowedPayload,
		IsProtobuf: true,
	}, zap.NewNop()))
	assert.False(t, checkVaultAccess(client, &pkgapp.WebSocketMessage{
		Type:       NoteReceiveModify,
		Data:       deniedPayload,
		IsProtobuf: true,
	}, zap.NewNop()))
}

func TestFileUploadChunkBinary_RejectsOutOfBoundsChunkAndOversizedWrite(t *testing.T) {
	testApp := app.NewTestApp(&app.Services{})
	wss := pkgapp.NewWebsocketServer(pkgapp.WSConfig{}, testApp)
	h := NewFileWSHandler(testApp)

	sessionID := "12345678-1234-1234-1234-123456789012"
	savePath := filepath.Join(t.TempDir(), "bounds.tmp")
	sess := &FileUploadBinaryChunkSession{
		ID:             sessionID,
		Vault:          "main",
		Path:           "assets/pic.png",
		PathHash:       "h1",
		Size:           100,
		ChunkSize:      64,
		TotalChunks:    2,
		SavePath:       savePath,
		uploadedChunks: make(map[uint32]struct{}),
	}
	wss.SetSession("1", sessionID, sess)

	user := &pkgapp.UserEntity{UID: 1}
	user.ID = "1"
	client := &pkgapp.WebsocketClient{
		Server: wss,
		WsCtx:  context.Background(),
		User:   user,
		Scope:  "p:ws c:* f:file_w",
	}

	// 1. Out-of-bounds chunkIndex (0xFFFFFFFF sparse file attack) must be rejected before creating file
	oobPayload := make([]byte, 40+4)
	copy(oobPayload[:36], sessionID)
	binary.BigEndian.PutUint32(oobPayload[36:40], 0xFFFFFFFF)
	copy(oobPayload[40:], []byte("boom"))
	h.FileUploadChunkBinary(client, oobPayload)
	assert.Empty(t, sess.uploadedChunks)
	assert.NoFileExists(t, savePath)

	// 2. Chunk exceeding declared session.Size (offset 64 + 50 > 100) must be rejected
	overflowPayload := make([]byte, 40+50)
	copy(overflowPayload[:36], sessionID)
	binary.BigEndian.PutUint32(overflowPayload[36:40], 1)
	h.FileUploadChunkBinary(client, overflowPayload)
	assert.Empty(t, sess.uploadedChunks)
	assert.NoFileExists(t, savePath)
}

func TestFolderSync_ReadOnlyTokenCannotCreateFolders(t *testing.T) {
	folderSvc := new(servicemocks.MockFolderService)
	vaultSvc := new(servicemocks.MockVaultService)
	vaultSvc.On("GetOrCreate", mock.Anything, int64(1), "main").Return(nil, nil).Maybe()
	folderSvc.On("ListByUpdatedTimestamp", mock.Anything, int64(1), "main", int64(0)).Return(nil, nil)

	testApp := app.NewTestApp(&app.Services{
		FolderService: folderSvc,
		VaultService:  vaultSvc,
	})
	h := NewFolderWSHandler(testApp)

	user := &pkgapp.UserEntity{UID: 1}
	user.ID = "1"
	readOnlyClient := &pkgapp.WebsocketClient{
		WsCtx: context.Background(),
		User:  user,
		Scope: "p:ws c:* f:note_r",
	}

	h.FolderSync(readOnlyClient, &pkgapp.WebSocketMessage{
		Type: FolderReceiveSync,
		Data: []byte(`{"vault":"main","lastTime":0,"folders":[{"path":"injected","pathHash":"h-inj","mtime":1000}]}`),
	})

	folderSvc.AssertNotCalled(t, "UpdateOrCreate", mock.Anything, mock.Anything, mock.Anything)
}

func TestFileRename_CannotHijackUploadSessionInAnotherVault(t *testing.T) {
	fileSvc := new(servicemocks.MockFileService)
	fileSvc.On("Rename", mock.Anything, int64(1), mock.Anything).Return(nil, nil, assert.AnError)

	testApp := app.NewTestApp(&app.Services{FileService: fileSvc})
	wss := pkgapp.NewWebsocketServer(pkgapp.WSConfig{}, testApp)
	h := NewFileWSHandler(testApp)

	sessA := &FileUploadBinaryChunkSession{
		ID:             "12345678-1234-1234-1234-123456789012",
		Vault:          "vault-a",
		Path:           "doc.pdf",
		PathHash:       "shared-hash",
		uploadedChunks: make(map[uint32]struct{}),
	}
	wss.SetSession("1", sessA.ID, sessA)

	user := &pkgapp.UserEntity{UID: 1}
	user.ID = "1"
	client := &pkgapp.WebsocketClient{
		Server: wss,
		WsCtx:  context.Background(),
		User:   user,
		Vaults: "vault-b",
		Scope:  "p:ws c:* f:file_w",
	}

	h.FileRename(client, &pkgapp.WebSocketMessage{
		Type: FileReceiveRename,
		Data: []byte(`{"vault":"vault-b","path":"hijacked.pdf","pathHash":"h-new","oldPath":"doc.pdf","oldPathHash":"shared-hash"}`),
	})

	assert.Equal(t, "doc.pdf", sessA.Path, "vault-b FileRename must not mutate vault-a upload session path")
	assert.Equal(t, "shared-hash", sessA.PathHash, "vault-b FileRename must not mutate vault-a upload session pathHash")
}

func TestBindAndValidMessage_FollowsWireFramingStrictly(t *testing.T) {
	testApp := app.NewTestApp(&app.Services{})
	wss := pkgapp.NewWebsocketServer(pkgapp.WSConfig{}, testApp)
	RegisterProtobufHooks(wss)

	client := &pkgapp.WebsocketClient{
		Server: wss,
		User:   &pkgapp.UserEntity{UID: 1},
		Vaults: "public",
		Scope:  "p:ws c:* f:*",
	}

	// Text JSON frame (IsProtobuf=false) decodes as JSON even if protobuf hooks are registered
	var jsonTarget struct {
		Vault string `json:"vault"`
	}
	ok, errs := client.BindAndValidMessage(&pkgapp.WebSocketMessage{
		Type:       NoteReceiveModify,
		Data:       []byte(`{"vault":"public"}`),
		IsProtobuf: false,
	}, &jsonTarget)
	assert.True(t, ok, "unexpected errs: %v", errs)
	assert.Equal(t, "public", jsonTarget.Vault)

	// Binary protobuf frame (IsProtobuf=true) rejects JSON bytes instead of falling back
	ok, _ = client.BindAndValidMessage(&pkgapp.WebSocketMessage{
		Type:       NoteReceiveModify,
		Data:       []byte(`{"vault":"public"}`),
		IsProtobuf: true,
	}, &jsonTarget)
	assert.False(t, ok, "IsProtobuf=true must not fall back to JSON")
}

func TestSyncBatchEntry_AddBatch_SingleCompletionAndTotalMismatch(t *testing.T) {
	entry := &syncBatchEntry{
		Items:           make([]interface{}, 0),
		DelItems:        make([]interface{}, 0),
		MissingItems:    make([]interface{}, 0),
		TotalBatches:    2,
		ReceivedIndexes: make(map[int]struct{}),
	}

	ready, _, _, _, mismatch := entry.addBatch(0, 3, []interface{}{"a"}, nil, nil)
	assert.True(t, mismatch)
	assert.False(t, ready)

	ready, _, _, _, mismatch = entry.addBatch(0, 2, []interface{}{"a"}, nil, nil)
	assert.False(t, mismatch)
	assert.False(t, ready)

	ready, items, _, _, mismatch := entry.addBatch(1, 2, []interface{}{"b"}, nil, nil)
	assert.False(t, mismatch)
	assert.True(t, ready)
	assert.Equal(t, []interface{}{"a", "b"}, items)

	// Duplicate/late retransmit after completion must NOT trigger a second completion
	ready, items, _, _, mismatch = entry.addBatch(1, 2, []interface{}{"b"}, nil, nil)
	assert.False(t, mismatch)
	assert.False(t, ready)
	assert.Nil(t, items)
}
