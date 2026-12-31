package app

import (
	"fmt"
	"strconv"
	"time"

	"github.com/haierkeys/fast-note-sync-service/pkg/code"
	"go.uber.org/zap"
)

// Authorization handles the initial WebSocket authentication handshake and v1/v2 negotiation.
// Each connection permits at most one successful Authorization handshake (re-auth is rejected).
func (w *WebsocketServer) Authorization(c *WebsocketClient, msg *WebSocketMessage) {
	c.authMu.Lock()
	defer c.authMu.Unlock()

	if c.authenticated.Load() {
		log(LogWarn, "WS Authorization rejected: connection already authenticated", zap.String("traceID", c.TraceID))
		c.ToResponse(code.ErrorInvalidUserAuthToken.WithDetails("Connection already authenticated"), "Authorization")
		if c.conn != nil {
			_ = c.conn.WriteClose(1000, []byte("AlreadyAuthenticated"))
		}
		return
	}

	secretKey := w.app.GetAuthTokenKey()
	user, err := ParseTokenWithKey(string(msg.Data), secretKey)
	if err != nil {
		log(LogError, "WS Authorization FAILD", zap.Error(err))
		if appErr, ok := err.(*code.Code); ok {
			c.ToResponse(appErr, "Authorization")
		} else {
			c.ToResponse(code.ErrorInvalidUserAuthToken, "Authorization")
		}
		time.Sleep(2 * time.Second)
		if c.conn != nil {
			_ = c.conn.WriteClose(1000, []byte("AuthorizationFaild"))
		}
		return
	}

	uid, err := strconv.ParseInt(user.ID, 10, 64)
	if err != nil {
		log(LogError, "WS Authorization FAILD", zap.Error(err))
		c.ToResponse(code.ErrorInvalidUserAuthToken, "Authorization")
		time.Sleep(2 * time.Second)
		if c.conn != nil {
			_ = c.conn.WriteClose(1000, []byte("AuthorizationFaild"))
		}
		return
	}

	// Capture policy epoch before reading token policy so any concurrent KickToken/UpdateTokenScope
	// invalidates this in-flight handshake at registration time.
	authEpoch := w.authEpoch.Load()

	var scope, vaults string
	var expiredAt time.Time
	if w.tokenVerifyHandler != nil {
		reqClientType := c.reqClientType
		if reqClientType == "" && c.Ctx != nil {
			reqClientType = c.Ctx.GetHeader("x-client")
			if reqClientType == "" {
				reqClientType = c.Ctx.Query("client")
			}
		}
		reqUserAgent := c.userAgent
		if reqUserAgent == "" && c.Ctx != nil {
			reqUserAgent = c.Ctx.GetHeader("User-Agent")
		}
		reqIP := c.remoteAddr
		if reqIP == "" && c.Ctx != nil {
			reqIP = c.Ctx.ClientIP()
		}

		scope, vaults, expiredAt, err = w.tokenVerifyHandler(c.Context(), uid, user.TokenID, user.Nonce, reqClientType, c.ClientName(), c.ClientVersion(), reqUserAgent, reqIP)
		if err != nil {
			log(LogError, "WS Authorization FAILD: Token verify failed", zap.Error(err))
			if appErr, ok := err.(*code.Code); ok {
				c.ToResponse(appErr, "Authorization")
			} else {
				c.ToResponse(code.ErrorInvalidUserAuthToken, "Authorization")
			}
			time.Sleep(2 * time.Second)
			if c.conn != nil {
				_ = c.conn.WriteClose(1000, []byte("AuthorizationFaild"))
			}
			return
		}
	}

	userSelect, err := w.userVerifyHandler(c, uid)
	if userSelect == nil || err != nil {
		log(LogError, "WS Authorization FAILD USER Not Exist", zap.Error(err))
		if appErr, ok := err.(*code.Code); ok {
			c.ToResponse(appErr, "Authorization")
		} else {
			c.ToResponse(code.ErrorInvalidUserAuthToken, "Authorization")
		}
		time.Sleep(2 * time.Second)
		if c.conn != nil {
			_ = c.conn.WriteClose(1000, []byte("AuthorizationFaild"))
		}
		return
	}

	user.Nickname = userSelect.Nickname

	log(LogInfo, "WS Authorization", zap.String("uid", user.ID), zap.String("Nickname", user.Nickname), zap.Int64("TokenID", user.TokenID))
	_, userClientCount, registered := w.registerAuthenticatedClient(c, user, scope, vaults, expiredAt, authEpoch)
	if !registered {
		log(LogWarn, "WS Authorization rejected due to concurrent token policy update or closed connection", zap.String("uid", user.ID), zap.Int64("TokenID", user.TokenID))
		c.ToResponse(code.ErrorInvalidUserAuthToken, "Authorization")
		if c.conn != nil {
			_ = c.conn.WriteClose(1000, []byte("TokenPolicyUpdated"))
		}
		return
	}

	versionInfo := w.app.Version()
	authData := map[string]interface{}{
		"version":   versionInfo.Version,
		"gitTag":    versionInfo.GitTag,
		"buildTime": versionInfo.BuildTime,
		"changelog": versionInfo.Changelog,
	}

	protobufAck := c.Protocol == "protobuf" && c.PbEnabled
	if c.ProtoVersion >= 2 {
		syncUpChunkNum, syncDownChunkNum := w.app.SyncChunkNums()
		pipelineWindowUp, pipelineWindowDown := w.app.PipelineWindows()
		authData["syncUpChunkNum"] = syncUpChunkNum
		authData["syncDownChunkNum"] = syncDownChunkNum
		authData["pipelineWindowUp"] = pipelineWindowUp
		authData["pipelineWindowDown"] = pipelineWindowDown
		authData["protobufAck"] = protobufAck
		// Publish inbound acceptance before the peer can see protobufAck.
		c.setAcceptProtobuf(protobufAck)
	}

	c.ToResponse(code.Success.WithData(authData), "Authorization")

	// Auth's outbound switch follows the response write; ToResponse keeps Authorization as JSON.
	if c.ProtoVersion >= 2 {
		c.setUseProtobuf(protobufAck)
	}

	log(LogInfo, "WS User Enter", zap.String("uid", user.ID), zap.String("Nickname", user.Nickname), zap.Int("Count", userClientCount))
	go c.PingLoop(w.config.PingInterval)
}

// ClientInfo updates client metadata and negotiates Protobuf & version check info.
func (w *WebsocketServer) ClientInfo(c *WebsocketClient, msg *WebSocketMessage) {
	var info ClientInfoMessage
	if ok, errs := c.BindAndValidMessage(msg, &info); !ok {
		log(LogError, "WS ClientInfo Unmarshal FAILD", zap.Error(fmt.Errorf("%s", errs.ErrorsToString())))
		c.ToResponse(code.ErrorInvalidParams.WithDetails(errs.ErrorsToString()))
		return
	}

	platform := map[string]bool{
		"isDesktop": info.IsDesktop,
		"isMobile":  info.IsMobile,
		"isPhone":   info.IsPhone,
		"isTablet":  info.IsTablet,
		"isMacOS":   info.IsMacOS,
		"isWin":     info.IsWin,
		"isLinux":   info.IsLinux,
	}
	useProtobuf := c.Protocol == "protobuf" && info.Protobuf

	c.setClientInfo(info.Name, info.Type, info.Version, platform, info.OfflineSyncStrategy, useProtobuf)
	c.DiffMergePathsMu.Lock()
	c.DiffMergePaths = make(map[string]DiffMergeEntry)
	c.DiffMergePathsMu.Unlock()

	uidStr := clientUIDString(c)
	if useProtobuf {
		log(LogInfo, "WS Client upgraded to Protobuf successfully", zap.String("uid", uidStr))
	} else {
		log(LogInfo, "WS Client downgraded/disabled Protobuf successfully", zap.String("uid", uidStr))
	}

	log(LogInfo, "WS ClientInfo",
		zap.String("uid", uidStr),
		zap.String("name", c.ClientName()),
		zap.String("version", c.ClientVersion()),
		zap.String("offlineSyncStrategy", c.OfflineSyncStrategy()))

	checkVersionInfo := w.app.CheckVersion(c.ClientVersion())
	c.ToResponse(code.Success.WithData(checkVersionInfo), "ClientInfo")
}

// registerAuthenticatedClient atomically registers the connection in w.userClients,
// binds c.UserClients while holding w.mu, and then publishes User/TokenID/Scope/Vaults
// so concurrent business frames never observe an authenticated User before UserClients is ready.
func (w *WebsocketServer) registerAuthenticatedClient(c *WebsocketClient, user *UserEntity, scope, vaults string, expiredAt time.Time, expectedEpoch uint64) (ConnStorage, int, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.authEpoch.Load() != expectedEpoch || c.authenticated.Load() {
		return nil, 0, false
	}
	if c.WsCtx != nil && c.WsCtx.Err() != nil {
		return nil, 0, false
	}

	uid := user.ID
	if _, ok := w.userClients[uid]; !ok {
		w.userClients[uid] = make(ConnStorage)
	}
	w.userClients[uid][c.conn] = c
	c.UserClients = w.userClients[uid]

	c.infoMu.Lock()
	c.User = user
	c.TokenID = user.TokenID
	c.TokenExpiredAt = expiredAt
	c.Scope = scope
	c.Vaults = vaults
	c.infoMu.Unlock()
	c.authenticated.Store(true)

	return w.userClients[uid], len(w.userClients[uid]), true
}

// addUserClientIfAuthCurrent registers c only if no token policy update/kick occurred
// since expectedEpoch was captured prior to reading the token from storage.
func (w *WebsocketServer) addUserClientIfAuthCurrent(c *WebsocketClient, expectedEpoch uint64) (ConnStorage, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.authEpoch.Load() != expectedEpoch || c.authenticated.Load() {
		return nil, false
	}
	uid := c.User.ID
	if _, ok := w.userClients[uid]; !ok {
		w.userClients[uid] = make(ConnStorage)
	}
	w.userClients[uid][c.conn] = c
	c.UserClients = w.userClients[uid]
	c.authenticated.Store(true)
	return w.userClients[uid], true
}

// GetActiveTokenIDs gets all active token IDs for a specific user.
func (w *WebsocketServer) GetActiveTokenIDs(uid int64) map[int64]bool {
	w.mu.RLock()
	defer w.mu.RUnlock()

	activeTokens := make(map[int64]bool)
	uidStr := strconv.FormatInt(uid, 10)
	if clients, ok := w.userClients[uidStr]; ok {
		for _, client := range clients {
			if client.TokenID > 0 {
				activeTokens[client.TokenID] = true
			}
		}
	}
	return activeTokens
}

// GetActiveTokenClients gets all active token IDs and their client names for a specific user.
func (w *WebsocketServer) GetActiveTokenClients(uid int64) map[int64][]string {
	w.mu.RLock()
	defer w.mu.RUnlock()

	activeClients := make(map[int64][]string)
	uidStr := strconv.FormatInt(uid, 10)
	if clients, ok := w.userClients[uidStr]; ok {
		for _, client := range clients {
			if client.TokenID <= 0 {
				continue
			}
			if _, exists := activeClients[client.TokenID]; !exists {
				activeClients[client.TokenID] = []string{}
			}
			names := activeClients[client.TokenID]
			clientName := client.ClientName()
			nameExists := false
			for _, name := range names {
				if name == clientName {
					nameExists = true
					break
				}
			}
			if !nameExists && clientName != "" {
				activeClients[client.TokenID] = append(names, clientName)
			}
		}
	}
	return activeClients
}

// UpdateTokenScope updates the scope of all active connections for a specific token.
func (w *WebsocketServer) UpdateTokenScope(uid int64, tokenID int64, newScope string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.authEpoch.Add(1)

	uidStr := strconv.FormatInt(uid, 10)
	if clients, ok := w.userClients[uidStr]; ok {
		for _, client := range clients {
			if client.TokenID == tokenID {
				log(LogInfo, "WS UpdateTokenScope", zap.Int64("uid", uid), zap.Int64("tokenID", tokenID), zap.String("newScope", newScope))
				client.SetScope(newScope)
			}
		}
	}
}

// KickToken closes all connections for a specific token.
func (w *WebsocketServer) KickToken(uid int64, tokenID int64) {
	w.mu.Lock()
	w.authEpoch.Add(1)
	uidStr := strconv.FormatInt(uid, 10)
	var toKick []*WebsocketClient
	if clients, ok := w.userClients[uidStr]; ok {
		for _, client := range clients {
			if client.TokenID == tokenID {
				client.kicked.Store(true)
				toKick = append(toKick, client)
			}
		}
	}
	w.mu.Unlock()

	for _, client := range toKick {
		log(LogInfo, "WS KickToken", zap.Int64("uid", uid), zap.Int64("tokenID", tokenID))
		if client.conn != nil {
			_ = client.conn.WriteClose(1000, []byte("TokenRotatedOrRevoked"))
		}
	}
}

// KickUser closes all active WebSocket connections for the given user (e.g. after password change).
func (w *WebsocketServer) KickUser(uid int64) {
	w.mu.Lock()
	w.authEpoch.Add(1)
	uidStr := strconv.FormatInt(uid, 10)
	var toKick []*WebsocketClient
	if clients, ok := w.userClients[uidStr]; ok {
		for _, client := range clients {
			client.kicked.Store(true)
			toKick = append(toKick, client)
		}
	}
	w.mu.Unlock()

	for _, client := range toKick {
		log(LogInfo, "WS KickUser", zap.Int64("uid", uid), zap.Int64("tokenID", client.TokenID))
		if client.conn != nil {
			_ = client.conn.WriteClose(1000, []byte("UserSessionsRevoked"))
		}
	}
}
