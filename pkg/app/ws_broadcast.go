package app

import (
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/haierkeys/fast-note-sync-service/pkg/code"
	"github.com/haierkeys/fast-note-sync-service/pkg/json"
	"github.com/haierkeys/fast-note-sync-service/pkg/safego"
	"github.com/haierkeys/fast-note-sync-service/pkg/util"
	"github.com/lxzan/gws"
)

// BroadcastResponse converts the result to JSON/Protobuf and broadcasts it to all connected
// clients of the current user, filtered by vault allowlist and resource read permissions.
func (c *WebsocketClient) BroadcastResponse(code *code.Code, options ...any) {
	var actionType string
	if len(options) > 1 {
		actionType = options[1].(string)
	}

	if len(c.UserClients) <= 0 {
		return
	}

	content := Res{
		Code:    code.Code(),
		Status:  code.Status(),
		Message: code.MsgIn(c.Lang),
		Data:    code.Data(),
	}

	if code.HaveDetails() {
		content.Details = strings.Join(code.Details(), ",")
	}
	if code.HaveVault() {
		content.Vault = code.Vault()
	}
	if code.HaveContext() {
		content.Context = code.Context()
	}

	c.sendBroadcast(&content, actionType, options[0].(bool))
}

// broadcastRequiredReadFunction maps an outbound WS broadcast action to the
// read RBAC function a recipient client must possess to receive it.
func broadcastRequiredReadFunction(action string) string {
	switch {
	case strings.HasPrefix(action, "NoteSync"), strings.HasPrefix(action, "FolderSync"):
		return "note_r"
	case strings.HasPrefix(action, "FileSync"):
		return "file_r"
	case strings.HasPrefix(action, "SettingSync"):
		return "config_r"
	default:
		return ""
	}
}

func vaultString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// shouldReceiveBroadcast checks whether a recipient WebSocket client is allowed
// to receive a broadcast for the given vault and action, enforcing both Vaults
// allowlist and resource read permissions.
func shouldReceiveBroadcast(uc *WebsocketClient, vault string, action string) bool {
	if uc == nil || uc.User == nil || uc.User.UID <= 0 || uc.kicked.Load() {
		return false
	}
	vaults := uc.GetVaults()
	if vaults != "" {
		// Vault-restricted client: fail closed when vault is absent or not permitted
		if vault == "" || !util.VerifyVaultAccess(vaults, vault) {
			return false
		}
	}
	scope := uc.GetScope()
	if scope != "" {
		if reqFn := broadcastRequiredReadFunction(action); reqFn != "" {
			if !VerifyPermissions(scope, "ws", uc.ClientType(), reqFn) {
				return false
			}
		} else if action == "ShareSyncRefresh" {
			if !VerifyPermissions(scope, "ws", uc.ClientType(), "note_r") && !VerifyPermissions(scope, "ws", uc.ClientType(), "file_r") {
				return false
			}
		}
	}
	return true
}

func (c *WebsocketClient) sendBroadcast(content *Res, actionType string, isExcludeSelf bool) {
	// Only copy the target connection list while holding the lock, then release it right
	// away — WriteMessage can block (slow device / network jitter) and must not happen
	// while holding c.Server.mu.
	c.Server.mu.RLock()
	targets := make([]*WebsocketClient, 0, len(c.UserClients))
	for _, uc := range c.UserClients {
		if uc.conn == nil {
			continue
		}
		if isExcludeSelf && uc.conn == c.conn {
			continue
		}
		if !shouldReceiveBroadcast(uc, vaultString(content.Vault), actionType) {
			continue
		}
		targets = append(targets, uc)
	}
	c.Server.mu.RUnlock()

	if len(targets) == 0 {
		return
	}

	var jsonBytes []byte
	if actionType != "" {
		mBytes, _ := json.Marshal(content)
		jsonBytes = []byte(fmt.Sprintf(`%s|%s`, actionType, string(mBytes)))
	} else {
		jsonBytes, _ = json.Marshal(content)
	}

	// Fan out concurrently per connection: gws Conn.WriteMessage internally serializes
	// writes per connection via c.mu, so concurrent writes across distinct connections
	// are safe and prevent a slow device from stalling broadcasts to other devices.
	var wg sync.WaitGroup
	for _, uc := range targets {
		wg.Add(1)
		safego.Go(getWSLogger(), func() {
			defer wg.Done()

			var err error
			if uc.UseProtobuf() && uc.Server.ProtobufEncoder != nil && actionType != "" {
				var pbBytes []byte
				pbBytes, err = uc.Server.ProtobufEncoder(actionType, content)
				if err == nil {
					err = uc.writeMessage(gws.OpcodeBinary, pbBytes)
				}
			} else {
				err = uc.writeMessage(gws.OpcodeText, jsonBytes)
			}

			if err != nil {
				if uc.failCount.Add(1) == 4 {
					_ = uc.conn.WriteClose(1000, []byte("broadcast failed"))
				}
			} else {
				uc.failCount.Store(0)
			}
		})
	}
	wg.Wait()
}

// BroadcastClientInfo broadcasts version information to all connected clients.
func (w *WebsocketServer) BroadcastClientInfo() {
	w.mu.RLock()
	clients := make([]*WebsocketClient, 0, len(w.clients))
	for _, c := range w.clients {
		clients = append(clients, c)
	}
	w.mu.RUnlock()

	for _, c := range clients {
		if c.User == nil {
			continue
		}
		checkVersionInfo := w.app.CheckVersion(c.ClientVersion())
		if checkVersionInfo.VersionIsNew || checkVersionInfo.PluginVersionIsNew {
			c.ToResponse(code.Success.WithData(checkVersionInfo), "ClientInfo")
		}
	}
}

// BroadcastToUser broadcasts a code response to all eligible connections belonging to uid.
func (w *WebsocketServer) BroadcastToUser(uid int64, code *code.Code, action string) {
	uidStr := strconv.FormatInt(uid, 10)

	content := Res{
		Code:    code.Code(),
		Status:  code.Status(),
		Message: code.Lang.GetMessage(),
		Data:    code.Data(),
	}

	if code.HaveDetails() {
		content.Details = strings.Join(code.Details(), ",")
	}
	if code.HaveVault() {
		content.Vault = code.Vault()
	}

	w.mu.RLock()
	userClients, ok := w.userClients[uidStr]
	if !ok || len(userClients) == 0 {
		w.mu.RUnlock()
		return
	}
	targets := make([]*WebsocketClient, 0, len(userClients))
	for _, uc := range userClients {
		if uc.conn == nil {
			continue
		}
		if !shouldReceiveBroadcast(uc, vaultString(content.Vault), action) {
			continue
		}
		targets = append(targets, uc)
	}
	w.mu.RUnlock()

	if len(targets) == 0 {
		return
	}

	responseBytes, _ := json.Marshal(content)
	if action != "" {
		responseBytes = []byte(fmt.Sprintf(`%s|%s`, action, string(responseBytes)))
	}

	b := gws.NewBroadcaster(gws.OpcodeText, responseBytes)
	defer b.Close()

	for _, uc := range targets {
		if err := b.Broadcast(uc.conn); err != nil {
			if uc.failCount.Add(1) == 4 {
				_ = uc.conn.WriteClose(1000, []byte("broadcast failed"))
			}
		} else {
			uc.failCount.Store(0)
		}
	}
}
