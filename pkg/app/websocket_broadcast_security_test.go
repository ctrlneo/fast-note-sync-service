package app

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/haierkeys/fast-note-sync-service/pkg/code"
	"github.com/haierkeys/fast-note-sync-service/pkg/workerpool"
	"github.com/lxzan/gws"
	"github.com/stretchr/testify/assert"
	"go.uber.org/zap"
)

func TestShouldReceiveBroadcast_EnforcesVaultAndReadScope(t *testing.T) {
	vaultAClient := &WebsocketClient{
		User:   &UserEntity{UID: 1},
		Vaults: "vault-a",
		Scope:  "p:ws c:Obsidian f:note_rw,file_rw",
	}
	vaultAClient.setClientInfo("Mac", "Obsidian", "1.0", nil, "", false)

	vaultBClient := &WebsocketClient{
		User:   &UserEntity{UID: 1},
		Vaults: "vault-b",
		Scope:  "p:ws c:Obsidian f:note_rw,file_rw",
	}
	vaultBClient.setClientInfo("iPhone", "Obsidian", "1.0", nil, "", false)

	noteOnlyClient := &WebsocketClient{
		User:  &UserEntity{UID: 1},
		Scope: "p:ws c:Obsidian f:note_r",
	}
	noteOnlyClient.setClientInfo("Reader", "Obsidian", "1.0", nil, "", false)

	// Vault A update reaches Vault A client, NEVER Vault B client
	assert.True(t, shouldReceiveBroadcast(vaultAClient, "vault-a", "NoteSyncModify"))
	assert.False(t, shouldReceiveBroadcast(vaultBClient, "vault-a", "NoteSyncModify"))

	// Vault B update reaches Vault B client, NEVER Vault A client
	assert.False(t, shouldReceiveBroadcast(vaultAClient, "vault-b", "NoteSyncModify"))
	assert.True(t, shouldReceiveBroadcast(vaultBClient, "vault-b", "NoteSyncModify"))

	// Missing vault on broadcast fails closed for vault-restricted client
	assert.False(t, shouldReceiveBroadcast(vaultAClient, "", "NoteSyncModify"))

	// Resource read permission enforced per action type
	assert.True(t, shouldReceiveBroadcast(noteOnlyClient, "vault-a", "NoteSyncModify"))
	assert.True(t, shouldReceiveBroadcast(noteOnlyClient, "vault-a", "FolderSyncModify"))
	assert.True(t, shouldReceiveBroadcast(noteOnlyClient, "vault-a", "ShareSyncRefresh"))
	assert.False(t, shouldReceiveBroadcast(noteOnlyClient, "vault-a", "FileSyncUpdate"))
	assert.False(t, shouldReceiveBroadcast(noteOnlyClient, "vault-a", "SettingSyncModify"))

	// Unauthenticated client never receives broadcasts
	assert.False(t, shouldReceiveBroadcast(&WebsocketClient{}, "vault-a", "NoteSyncModify"))

	// Kicking a token immediately prevents broadcasts even before OnClose finishes
	vaultAClient.TokenID = 42
	wss := &WebsocketServer{
		userClients: map[string]ConnStorage{
			"1": {nil: vaultAClient},
		},
	}
	handshakeEpoch := wss.authEpoch.Load()
	wss.KickToken(1, 42)
	assert.False(t, shouldReceiveBroadcast(vaultAClient, "vault-a", "NoteSyncModify"))

	// An in-flight handshake that read policy before KickToken must be rejected at registration
	inFlightClient := &WebsocketClient{
		User:    &UserEntity{UID: 1},
		TokenID: 42,
		Vaults:  "vault-a",
	}
	inFlightClient.User.ID = "1"
	_, ok := wss.addUserClientIfAuthCurrent(inFlightClient, handshakeEpoch)
	assert.False(t, ok, "stale in-flight handshake must not register after concurrent KickToken")

	// A fresh handshake after KickToken registers cleanly
	freshEpoch := wss.authEpoch.Load()
	_, ok = wss.addUserClientIfAuthCurrent(inFlightClient, freshEpoch)
	assert.True(t, ok)

	// Re-authenticating an already-authenticated connection as another user must be rejected
	// so it can never remain in User 1's broadcast pool under User 2's credentials.
	user2 := &UserEntity{UID: 2, TokenID: 99}
	user2.ID = "2"
	_, _, reauthOK := wss.registerAuthenticatedClient(inFlightClient, user2, "", "", time.Time{}, wss.authEpoch.Load())
	assert.False(t, reauthOK, "re-authentication on an already authenticated connection must fail")
	assert.Equal(t, int64(1), inFlightClient.Principal().UID)
	assert.Empty(t, wss.userClients["2"])
}

func TestWebsocketClient_RegisterAuthenticatedClient_AtomicAndSingleShot(t *testing.T) {
	wss := &WebsocketServer{
		userClients: make(map[string]ConnStorage),
	}
	client := &WebsocketClient{}
	client.initContext("trace-auth-1")
	defer client.cancelContext()

	userA := &UserEntity{UID: 10, TokenID: 100}
	userA.ID = "10"
	_, count, ok := wss.registerAuthenticatedClient(client, userA, "p:ws f:note_r", "vault-a", time.Time{}, wss.authEpoch.Load())
	assert.True(t, ok)
	assert.Equal(t, 1, count)
	assert.Equal(t, int64(10), client.Principal().UID)
	assert.Equal(t, "vault-a", client.Principal().Vaults)

	// Second attempt on same connection must fail and leave userA's policy untouched.
	userB := &UserEntity{UID: 20, TokenID: 200}
	userB.ID = "20"
	_, _, ok = wss.registerAuthenticatedClient(client, userB, "", "", time.Time{}, wss.authEpoch.Load())
	assert.False(t, ok)
	assert.Equal(t, int64(10), client.Principal().UID)
	assert.Equal(t, "vault-a", client.Principal().Vaults)
	assert.Nil(t, wss.userClients["20"])

	// Closed connection cannot register even with a current epoch.
	closedClient := &WebsocketClient{}
	closedClient.initContext("trace-closed")
	closedClient.cancelContext()
	_, _, ok = wss.registerAuthenticatedClient(closedClient, userB, "", "", time.Time{}, wss.authEpoch.Load())
	assert.False(t, ok)
}

func TestWebsocketClient_ConcurrentAuthAndFirstBusinessFrame(t *testing.T) {
	wss := &WebsocketServer{
		clients:     make(ConnStorage),
		userClients: make(map[string]ConnStorage),
	}
	client := &WebsocketClient{Server: wss}
	client.initContext("trace-race")
	defer client.cancelContext()

	user := &UserEntity{UID: 7, TokenID: 77}
	user.ID = "7"

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _, ok := wss.registerAuthenticatedClient(client, user, "p:ws f:note_rw", "vault-a", time.Time{}, wss.authEpoch.Load())
		assert.True(t, ok)
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			if client.GetUser() != nil {
				// Once identity is visible, UserClients must already be populated and broadcast must not race.
				assert.True(t, client.Principal().IsAuthenticated())
				client.BroadcastResponse(code.Success.WithVault("vault-a"), true, "NoteSyncModify")
				return
			}
		}
	}()
	wg.Wait()
}

func TestWebsocketServer_CloseAllConnectionsDrainsInFlightHandlers(t *testing.T) {
	wss := &WebsocketServer{
		clients:     make(ConnStorage),
		userClients: make(map[string]ConnStorage),
	}

	assert.True(t, wss.beginHandler())
	var finished atomic.Bool
	go func() {
		time.Sleep(30 * time.Millisecond)
		finished.Store(true)
		wss.endHandler()
	}()

	wss.CloseAllConnections()
	// New handlers must be rejected once shutdown starts.
	assert.False(t, wss.beginHandler())

	wss.WaitAllClosed(time.Second)
	assert.True(t, finished.Load(), "WaitAllClosed must wait for admitted in-flight WS handlers to finish")
}

type stubWSAppContainer struct {
	pool *workerpool.Pool
}

func (s *stubWSAppContainer) Logger() *zap.Logger { return zap.NewNop() }
func (s *stubWSAppContainer) SubmitTask(ctx context.Context, task func(context.Context) error) error {
	return s.pool.Submit(ctx, task)
}
func (s *stubWSAppContainer) SubmitTaskAsync(ctx context.Context, task func(context.Context) error) error {
	return s.pool.SubmitAsync(ctx, task)
}
func (s *stubWSAppContainer) Version() VersionInfo                 { return VersionInfo{} }
func (s *stubWSAppContainer) CheckVersion(string) CheckVersionInfo { return CheckVersionInfo{} }
func (s *stubWSAppContainer) Validator() ValidatorInterface        { return nil }
func (s *stubWSAppContainer) IsReturnSuccess() bool                { return false }
func (s *stubWSAppContainer) GetAuthTokenKey() string              { return "" }
func (s *stubWSAppContainer) IsProductionMode() bool               { return true }
func (s *stubWSAppContainer) GetTokenService() any                 { return nil }
func (s *stubWSAppContainer) SyncChunkNums() (int, int)            { return 10, 10 }
func (s *stubWSAppContainer) PipelineWindows() (int, int)          { return 0, 0 }

func TestWebsocketServer_QueuedBinaryChunkCancelledBeforeExecStillDrains(t *testing.T) {
	pool := workerpool.New(&workerpool.Config{MaxWorkers: 1, QueueSize: 4}, zap.NewNop())
	defer pool.Shutdown(context.Background())

	wss := NewWebsocketServer(WSConfig{}, &stubWSAppContainer{pool: pool})
	var handlerRan atomic.Bool
	wss.UseBinary("00", func(*WebsocketClient, []byte) {
		handlerRan.Store(true)
	})

	// Occupy the single worker so the binary chunk task stays queued.
	workerStarted := make(chan struct{})
	releaseWorker := make(chan struct{})
	assert.NoError(t, pool.SubmitAsync(context.Background(), func(context.Context) error {
		close(workerStarted)
		<-releaseWorker
		return nil
	}))
	<-workerStarted

	user := &UserEntity{UID: 1}
	user.ID = "1"
	client := &WebsocketClient{
		Server: wss,
		User:   user,
		Scope:  "p:ws c:* f:file_w",
	}
	client.initContext("trace-queued-cancel")

	// Queue binary chunk while worker is occupied.
	wss.handleBinaryMessage(client, []byte("00chunk-data"))

	// Disconnect (cancel WsCtx) BEFORE the worker picks up the queued task.
	client.cancelContext()
	wss.CloseAllConnections()

	// Release worker; queued task must run its defer endHandler() without invoking handler.
	close(releaseWorker)

	start := time.Now()
	wss.WaitAllClosed(2 * time.Second)
	assert.Less(t, time.Since(start), time.Second, "WaitAllClosed must return promptly without leaking handlerWg")
	assert.False(t, handlerRan.Load(), "cancelled connection chunk must not execute business handler")
}

func TestWebsocketServer_KickUserAndTokenExpiryBlockSyncAndBroadcast(t *testing.T) {
	wss := NewWebsocketServer(WSConfig{}, &stubWSAppContainer{})

	user := &UserEntity{UID: 9}
	user.ID = "9"
	c1 := &WebsocketClient{User: user, TokenID: 101, Scope: "p:ws c:* f:*"}
	c2 := &WebsocketClient{User: user, TokenID: 102, Scope: "p:ws c:* f:*"}
	wss.userClients["9"] = ConnStorage{
		new(gws.Conn): c1,
		new(gws.Conn): c2,
	}
	epochBefore := wss.authEpoch.Load()

	wss.KickUser(9)
	assert.Greater(t, wss.authEpoch.Load(), epochBefore, "KickUser must bump authEpoch")
	assert.True(t, c1.IsKicked())
	assert.True(t, c2.IsKicked())
	assert.False(t, shouldReceiveBroadcast(c1, "main", "NoteSyncModify"))

	expired := &WebsocketClient{
		User:           user,
		TokenID:        103,
		TokenExpiredAt: time.Now().Add(-time.Second),
		Scope:          "p:ws c:* f:*",
	}
	assert.True(t, expired.IsTokenExpired())
	assert.False(t, shouldReceiveBroadcast(expired, "main", "NoteSyncModify"))
}
