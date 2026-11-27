package app

import (
	"testing"

	"github.com/stretchr/testify/assert"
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
}
