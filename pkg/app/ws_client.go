package app

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	ut "github.com/go-playground/universal-translator"
	validatorV10 "github.com/go-playground/validator/v10"
	"github.com/haierkeys/fast-note-sync-service/pkg/code"
	"github.com/haierkeys/fast-note-sync-service/pkg/json"
	"github.com/haierkeys/fast-note-sync-service/pkg/timex"
	"github.com/lxzan/gws"
	"go.uber.org/zap"
	"golang.org/x/sync/singleflight"
)

type WebSocketMessage struct {
	Type       string `json:"type"` // Operation type, e.g., "upload", "update", "delete" // 操作类型，例如 "upload", "update", "delete"
	Data       []byte `json:"data"` // File data (only used for upload and update) // 文件数据（仅在上传和更新时使用）
	IsProtobuf bool   `json:"-"`    // True when unpacked from an inbound "pb" binary envelope
}

type ClientInfoMessage struct {
	Name                string `json:"name"`                // Client name // 客户端名称
	Version             string `json:"version"`             // Client version // 客户端版本
	Type                string `json:"type"`                // Client type "web" | "desktop" | "mobile" | "obsidianPlugin" // 客户端类型 "web" | "desktop" | "mobile" | "obsidianPlugin"
	IsDesktop           bool   `json:"isDesktop"`           // Is desktop // 是否为桌面端
	IsMobile            bool   `json:"isMobile"`            // Is mobile // 是否为移动端
	IsPhone             bool   `json:"isPhone"`             // Is phone // 是否为手机
	IsTablet            bool   `json:"isTablet"`            // Is tablet // 是否为平板
	IsMacOS             bool   `json:"isMacOS"`             // Is macOS // 是否为 macOS
	IsWin               bool   `json:"isWin"`               // Is Windows // 是否为 Windows
	IsLinux             bool   `json:"isLinux"`             // Is Linux // 是否为 Linux
	OfflineSyncStrategy string `json:"offlineSyncStrategy"` // Offline device sync strategy "newTimeMerge" | "ignoreTimeMerge" // 离线设备同步策略 "newTimeMerge" | "ignoreTimeMerge"
	Protobuf            bool   `json:"protobuf"`            // Use protobuf // 是否使用 protobuf
}

type WSConfig struct {
	GWSOption    gws.ServerOption
	PingInterval time.Duration
	PingWait     time.Duration
	// WriteTimeout application-layer write deadline for outbound messages (ToResponse/
	// BroadcastResponse/SendBinary etc.); already resolved by the caller (nil-vs-zero
	// distinguished at the config layer), so 0 here means "no deadline" (old behavior)
	// and is NOT replaced by an internal default.
	WriteTimeout time.Duration
}

// DiffMergeEntry represents an entry in DiffMergePaths
// DiffMergeEntry 表示 DiffMergePaths 中的条目
type DiffMergeEntry struct {
	CreatedAt time.Time // Entry creation time // 条目创建时间
}

// WSClientInfo WebSocket client information for API responses
// WSClientInfo 用于 API 响应的 WebSocket 客户端信息
type WSClientInfo struct {
	UID           string          `json:"uid"`
	Nickname      string          `json:"nickname"`
	ClientName    string          `json:"clientName"`
	ClientType    string          `json:"clientType"`
	ClientVersion string          `json:"clientVersion"`
	PlatformInfo  map[string]bool `json:"platformInfo"`
	RemoteAddr    string          `json:"remoteAddr"`
	StartTime     timex.Time      `json:"startTime"`
	TraceID       string          `json:"traceId"`
	TokenID       int64           `json:"tokenId"`
}

// WebsocketClient stores each WebSocket connection and its associated state.
// WebsocketClient 结构体来存储每个 WebSocket 连接及其相关状态。
type WebsocketClient struct {
	conn                *gws.Conn                 // Underlying WebSocket connection handle // WebSocket 底层连接句柄
	done                chan struct{}             // Close signal channel, used for graceful shutdown // 关闭信号通道，用于优雅关闭读/写协程
	app                 AppContainer              // App Container reference // App Container 引用
	Server              *WebsocketServer          // WebSocket server reference // WebSocket 服务器引用，用于访问全局状态（如会话）
	Ctx                 *gin.Context              // Original HTTP upgrade request context // 原始 HTTP 升级请求的上下文
	WsCtx               context.Context           // Long-lifecycle context for WebSocket connection // WebSocket 连接的长生命周期 context
	WsCancel            context.CancelFunc        // Used to cancel WsCtx // 用于取消 WsCtx
	TraceID             string                    // Trace ID of the connection // 连接的追踪 ID
	User                *UserEntity               // Authenticated user info // 已认证用户信息，通常在握手阶段绑定
	UserClients         ConnStorage               // User connection pool // 用户连接池，支持多设备在线时广播或单点通信
	SF                  *singleflight.Group       // Concurrency control // 并发控制：相同 key 的请求只执行一次，其余等待结果
	BinaryMu            sync.Mutex                // Synchronization lock when reading and writing data // 用于读写数据时的同步锁
	infoMu              sync.RWMutex              // Guards client-reported connection metadata and mutable token policy // 保护客户端连接元数据及动态更新的令牌策略
	clientName          string                    // Client name; access via ClientName()
	clientType          string                    // Client type; access via ClientType()
	clientPlatform      map[string]bool           // Client platform details; access via ClientPlatform()
	clientVersion       string                    // Client version; access via ClientVersion()
	offlineSyncStrategy string                    // Offline device sync strategy; access via OfflineSyncStrategy()
	useProtobuf         bool                      // Whether outbound responses use protobuf; access via UseProtobuf()
	acceptProtobuf      bool                      // Whether inbound pb frames are accepted; published before Authorization write (#542)
	StartTime           timex.Time                // Connection start time // 连接开始时间
	IsFirstSync         bool                      // Whether it's the first sync // 是否是第一次同步过
	DiffMergePaths      map[string]DiffMergeEntry // File paths needing merging // 需要合并的文件路径，包含创建时间用于超时清理
	DiffMergePathsMu    sync.RWMutex              // Mutex lock to prevent concurrency conflicts // 互斥锁，防止并发冲突
	failCount           atomic.Int32              // Consecutive broadcast failure counter
	lastPongAt          atomic.Int64              // Unix timestamp of last received pong
	kicked              atomic.Bool               // Set on token revoke/rotate/update to immediately block further broadcasts
	authMu              sync.Mutex                // Serializes Authorization handshake attempts on this connection
	authenticated       atomic.Bool               // True once the connection has completed a single Authorization handshake
	TokenID             int64                     // Bound Token ID // 绑定的令牌 ID
	TokenExpiredAt      time.Time                 // Bound Token expiration timestamp (zero = no runtime expiry set)
	Scope               string                    // Token Scope // 令牌权限范围
	Vaults              string                    // Restrict Vaults // 限制笔记库
	Lang                string                    // Language preference // 语言偏好
	Protocol            string                    // Protocol "protobuf" or other // 协议 "protobuf" 或其他
	ProtoVersion        int                       // Client-declared handshake protocol version, from URL query "pv"
	PbEnabled           bool                      // Client's local protobufEnabled setting, from URL query "pb"
	currentAction       string                    // Current action type being processed
	remoteAddr          string                    // Client real IP address (snapshotted before HTTP upgrade handler returns)
	reqClientType       string                    // Handshake x-client/client value (snapshotted before HTTP upgrade handler returns)
	userAgent           string                    // Handshake User-Agent header (snapshotted before HTTP upgrade handler returns)
	trans               ut.Translator             // Validator translator (snapshotted before HTTP upgrade handler returns)
}

// ClientName returns the client-reported name (e.g. "Mac", "Windows", "iPhone").
func (c *WebsocketClient) ClientName() string {
	c.infoMu.RLock()
	defer c.infoMu.RUnlock()
	return c.clientName
}

// ClientType returns the client-reported type ("web" | "desktop" | "mobile" | "obsidianPlugin").
func (c *WebsocketClient) ClientType() string {
	c.infoMu.RLock()
	defer c.infoMu.RUnlock()
	return c.clientType
}

// ClientVersion returns the client-reported version (e.g. "1.2.4").
func (c *WebsocketClient) ClientVersion() string {
	c.infoMu.RLock()
	defer c.infoMu.RUnlock()
	return c.clientVersion
}

// ClientPlatform returns the client-reported platform flags.
func (c *WebsocketClient) ClientPlatform() map[string]bool {
	c.infoMu.RLock()
	defer c.infoMu.RUnlock()
	return c.clientPlatform
}

// OfflineSyncStrategy returns the client-reported offline sync strategy.
func (c *WebsocketClient) OfflineSyncStrategy() string {
	c.infoMu.RLock()
	defer c.infoMu.RUnlock()
	return c.offlineSyncStrategy
}

// UseProtobuf reports whether this connection negotiated outbound protobuf responses.
func (c *WebsocketClient) UseProtobuf() bool {
	c.infoMu.RLock()
	defer c.infoMu.RUnlock()
	return c.useProtobuf
}

// acceptsProtobuf reports whether inbound pb-prefixed frames are accepted on this connection.
func (c *WebsocketClient) acceptsProtobuf() bool {
	c.infoMu.RLock()
	defer c.infoMu.RUnlock()
	return c.acceptProtobuf || c.useProtobuf
}

// GetScope returns the client's current RBAC scope safely under concurrent policy updates.
func (c *WebsocketClient) GetScope() string {
	c.infoMu.RLock()
	defer c.infoMu.RUnlock()
	return c.Scope
}

// SetScope updates the client's RBAC scope safely under concurrent reads.
func (c *WebsocketClient) SetScope(scope string) {
	c.infoMu.Lock()
	defer c.infoMu.Unlock()
	c.Scope = scope
}

// GetVaults returns the client's vault allowlist safely.
func (c *WebsocketClient) GetVaults() string {
	c.infoMu.RLock()
	defer c.infoMu.RUnlock()
	return c.Vaults
}

// GetUser returns the authenticated user entity safely under infoMu.
func (c *WebsocketClient) GetUser() *UserEntity {
	if c == nil {
		return nil
	}
	c.infoMu.RLock()
	defer c.infoMu.RUnlock()
	return c.User
}

// IsKicked reports whether the connection has been marked kicked due to token revocation/rotation.
func (c *WebsocketClient) IsKicked() bool {
	return c.kicked.Load()
}

// Principal builds a live, concurrency-safe authorization Principal snapshot for this WS connection.
func (c *WebsocketClient) Principal() Principal {
	if c == nil {
		return Principal{}
	}
	c.infoMu.RLock()
	p := Principal{
		TokenID:    c.TokenID,
		Scope:      c.Scope,
		Vaults:     c.Vaults,
		ClientType: c.clientType,
	}
	if c.User != nil {
		p.UID = c.User.UID
	}
	c.infoMu.RUnlock()
	return p
}

// ContextWithClient returns the connection context enriched with live ClientInfo and Principal.
func (c *WebsocketClient) ContextWithClient() context.Context {
	ctx := c.Context()
	c.infoMu.RLock()
	info := ClientInfo{
		Type:    c.clientType,
		Name:    c.clientName,
		Version: c.clientVersion,
	}
	p := Principal{
		TokenID:    c.TokenID,
		Scope:      c.Scope,
		Vaults:     c.Vaults,
		ClientType: c.clientType,
	}
	if c.User != nil {
		p.UID = c.User.UID
	}
	c.infoMu.RUnlock()
	ctx = WithPrincipal(ctx, p)
	return WithClientInfo(ctx, info)
}

// setClientInfo atomically updates all client-reported connection metadata under infoMu.
func (c *WebsocketClient) setClientInfo(name, clientType, version string, platform map[string]bool, offlineSyncStrategy string, useProtobuf bool) {
	c.infoMu.Lock()
	defer c.infoMu.Unlock()
	c.clientName = name
	c.clientType = clientType
	c.clientVersion = version
	c.clientPlatform = platform
	c.offlineSyncStrategy = offlineSyncStrategy
	c.useProtobuf = useProtobuf
	c.acceptProtobuf = useProtobuf
}

// setUseProtobuf sets outbound useProtobuf (and keeps inbound acceptance aligned), guarded by infoMu.
func (c *WebsocketClient) setUseProtobuf(useProtobuf bool) {
	c.infoMu.Lock()
	defer c.infoMu.Unlock()
	c.useProtobuf = useProtobuf
	c.acceptProtobuf = useProtobuf
}

// setAcceptProtobuf publishes inbound pb acceptance before the auth response reaches the peer.
func (c *WebsocketClient) setAcceptProtobuf(accept bool) {
	c.infoMu.Lock()
	defer c.infoMu.Unlock()
	c.acceptProtobuf = accept
}

// IsTokenExpired reports whether the connection's bound token has passed its expiration time.
func (c *WebsocketClient) IsTokenExpired() bool {
	c.infoMu.RLock()
	exp := c.TokenExpiredAt
	c.infoMu.RUnlock()
	return !exp.IsZero() && time.Now().After(exp)
}

// Close closes the underlying WebSocket connection with the given close code and reason.
func (c *WebsocketClient) Close(closeCode uint16, reason string) {
	if c != nil && c.conn != nil {
		_ = c.conn.WriteClose(closeCode, []byte(reason))
	}
}

func (c *WebsocketClient) initContext(traceID string) {
	ctx := context.Background()
	ctx = context.WithValue(ctx, TraceIDKey, traceID)
	c.WsCtx, c.WsCancel = context.WithCancel(ctx)
	c.TraceID = traceID
}

func (c *WebsocketClient) cancelContext() {
	if c.WsCancel != nil {
		c.WsCancel()
	}
}

// Context returns the context of the WebSocket connection.
func (c *WebsocketClient) Context() context.Context {
	if c.WsCtx == nil {
		panic("WebsocketClient.WsCtx is not initialized")
	}
	return c.WsCtx
}

// WithTimeout creates a sub context with timeout.
func (c *WebsocketClient) WithTimeout(timeout time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(c.WsCtx, timeout)
}

// CleanupExpiredDiffMergePaths cleans up expired DiffMergePaths entries.
func (c *WebsocketClient) CleanupExpiredDiffMergePaths(timeout time.Duration) int {
	c.DiffMergePathsMu.Lock()
	defer c.DiffMergePathsMu.Unlock()

	if c.DiffMergePaths == nil {
		return 0
	}

	now := time.Now()
	cleanedCount := 0
	for path, entry := range c.DiffMergePaths {
		if now.Sub(entry.CreatedAt) > timeout {
			delete(c.DiffMergePaths, path)
			cleanedCount++
		}
	}
	return cleanedCount
}

// ClearAllDiffMergePaths cleans up all DiffMergePaths entries.
func (c *WebsocketClient) ClearAllDiffMergePaths() int {
	c.DiffMergePathsMu.Lock()
	defer c.DiffMergePathsMu.Unlock()

	if c.DiffMergePaths == nil {
		return 0
	}

	count := len(c.DiffMergePaths)
	c.DiffMergePaths = make(map[string]DiffMergeEntry)
	return count
}

// BindAndValid decodes and validates a WebSocket message payload using the current action.
func (c *WebsocketClient) BindAndValid(data []byte, obj any) (bool, ValidErrors) {
	return c.BindAndValidWithAction(c.currentAction, data, obj)
}

// BindAndValidMessage decodes and validates a WebSocket message payload strictly following
// the message's actual wire framing (msg.IsProtobuf), matching checkVaultAccess to prevent
// JSON/Protobuf parser differentials.
func (c *WebsocketClient) BindAndValidMessage(msg *WebSocketMessage, obj any) (bool, ValidErrors) {
	if msg == nil {
		return false, ValidErrors{&ValidError{
			Key:     "body",
			Message: "Empty message",
		}}
	}
	if msg.IsProtobuf {
		if c.Server == nil || c.Server.ProtobufDecoder == nil {
			return false, ValidErrors{&ValidError{
				Key:     "body",
				Message: "Protobuf decoder unavailable",
			}}
		}
		decoded, err := c.Server.ProtobufDecoder(msg.Type, msg.Data, obj)
		if err != nil {
			return false, ValidErrors{&ValidError{
				Key:     "body",
				Message: "Invalid protobuf message format",
			}}
		}
		if !decoded {
			return false, ValidErrors{&ValidError{
				Key:     "body",
				Message: "Unsupported protobuf action: " + msg.Type,
			}}
		}
		return c.validateStruct(obj)
	}

	if err := json.Unmarshal(msg.Data, obj); err != nil {
		return false, ValidErrors{&ValidError{
			Key:     "body",
			Message: "Invalid message format",
		}}
	}

	return c.validateStruct(obj)
}

// BindAndValidWithAction decodes (Protobuf or JSON) and validates a WebSocket message payload.
func (c *WebsocketClient) BindAndValidWithAction(action string, data []byte, obj any) (bool, ValidErrors) {
	if c.acceptsProtobuf() && c.Server != nil && c.Server.ProtobufDecoder != nil {
		decoded, err := c.Server.ProtobufDecoder(action, data, obj)
		if err != nil {
			return false, ValidErrors{&ValidError{
				Key:     "body",
				Message: "Invalid protobuf message format",
			}}
		}
		if decoded {
			return c.validateStruct(obj)
		}
	}

	if err := json.Unmarshal(data, obj); err != nil {
		return false, ValidErrors{&ValidError{
			Key:     "body",
			Message: "Invalid message format",
		}}
	}

	return c.validateStruct(obj)
}

func (c *WebsocketClient) translator() ut.Translator {
	if c.trans != nil {
		return c.trans
	}
	if c.Ctx != nil {
		if trans, ok := c.Ctx.Value("trans").(ut.Translator); ok {
			return trans
		}
	}
	return nil
}

func (c *WebsocketClient) validateStruct(obj any) (bool, ValidErrors) {
	if c.app == nil {
		return true, nil
	}
	validator := c.app.Validator()
	if validator == nil {
		return true, nil
	}
	if err := validator.ValidateStruct(obj); err != nil {
		var errs ValidErrors
		if validationErrors, ok := err.(validatorV10.ValidationErrors); ok {
			trans := c.translator()
			for _, validationErr := range validationErrors {
				msg := validationErr.Error()
				if trans != nil {
					msg = validationErr.Translate(trans)
				}
				errs = append(errs, &ValidError{
					Key:     validationErr.Field(),
					Message: msg,
				})
			}
		}
		return false, errs
	}
	return true, nil
}

// PingLoop sends periodic WebSocket Ping frames and cleans up expired DiffMergePaths.
func (c *WebsocketClient) PingLoop(PingInterval time.Duration) {
	ticker := time.NewTicker(PingInterval * time.Second)
	defer ticker.Stop()

	cleanupTicker := time.NewTicker(10 * time.Minute)
	defer cleanupTicker.Stop()

	c.lastPongAt.Store(time.Now().Unix())
	pingSent := false

	for {
		select {
		case <-c.done:
			log(LogInfo, "WS Client Close Ping")
			return
		case <-ticker.C:
			if c.conn == nil {
				return
			}
			if pingSent {
				lastPong := c.lastPongAt.Load()
				elapsed := time.Since(time.Unix(lastPong, 0))
				if elapsed > time.Duration(WSPingWait)*time.Second {
					log(LogWarn, "WS Client: no pong received within deadline, force closing",
						zap.Duration("sinceLastPong", elapsed),
						zap.String("traceID", c.TraceID))
					_ = c.conn.NetConn().Close()
					return
				}
			}
			_ = c.conn.NetConn().SetWriteDeadline(time.Now().Add(WSPingWriteTimeout * time.Second))
			if err := c.conn.WritePing(nil); err != nil {
				if strings.Contains(err.Error(), "use of closed network connection") {
					log(LogDebug, "WS Client Ping: connection closed")
				} else {
					log(LogError, "WS Client Ping err ", zap.Error(err))
					_ = c.conn.NetConn().Close()
				}
				return
			}
			_ = c.conn.NetConn().SetWriteDeadline(time.Time{})
			pingSent = true
		case <-cleanupTicker.C:
			if count := c.CleanupExpiredDiffMergePaths(1 * time.Hour); count > 0 {
				log(LogDebug, "PingLoop: cleaned up expired DiffMergePaths",
					zap.Int("count", count),
					zap.String("traceID", c.TraceID))
			}
		}
	}
}

// ToResponse converts the result to JSON or Protobuf and sends it to the client.
func (c *WebsocketClient) ToResponse(code *code.Code, action ...string) {
	var actionType string
	if len(action) > 0 {
		actionType = action[0]
	}

	content := Res{
		Code:    code.Code(),
		Status:  code.Status(),
		Message: code.MsgIn(c.Lang),
		Data:    code.Data(),
	}

	if code.HaveDetails() && !(gin.Mode() == gin.ReleaseMode && code.IsInternalError()) {
		content.Details = strings.Join(code.Details(), ",")
	}
	if code.HaveVault() {
		content.Vault = code.Vault()
	}
	if code.HaveContext() {
		content.Context = code.Context()
	}
	if code.HavePath() {
		content.Path = code.Path()
	}
	if code.HavePageIndex() {
		content.PageIndex = code.PageIndex()
	}

	if (c.app != nil && c.app.IsReturnSuccess()) || actionType != "" || code.Code() > 200 || code.HaveData() || code.HaveDetails() {
		if c.conn == nil {
			return
		}
		// Keep the Authorization handshake frame as JSON text even if a parallel ClientInfo
		// already enabled outbound protobuf.
		if actionType != "Authorization" && c.UseProtobuf() && c.Server != nil && c.Server.ProtobufEncoder != nil && actionType != "" {
			pbBytes, err := c.Server.ProtobufEncoder(actionType, &content)
			if err == nil {
				_ = c.writeMessage(gws.OpcodeBinary, pbBytes)
				return
			}
			log(LogError, "WS Protobuf encode failed, falling back to JSON", zap.Error(err), zap.String("uid", clientUIDString(c)))
		}

		responseBytes, _ := json.Marshal(content)
		if actionType != "" {
			responseBytes = []byte(fmt.Sprintf(`%s|%s`, actionType, string(responseBytes)))
		}
		c.send(responseBytes, false, false)
	}
}

func (c *WebsocketClient) send(responseBytes []byte, isBroadcast bool, isExcludeSelf bool) {
	c.sendMessage(responseBytes)
}

func (c *WebsocketClient) sendMessage(payload []byte) {
	_ = c.writeMessage(gws.OpcodeText, payload)
}

// writeMessage writes an application-layer message under the configured write deadline.
func (c *WebsocketClient) writeMessage(opcode gws.Opcode, payload []byte) error {
	if c.conn == nil {
		return fmt.Errorf("connection is nil")
	}
	timeout := c.Server.config.WriteTimeout
	if timeout > 0 {
		_ = c.conn.NetConn().SetWriteDeadline(time.Now().Add(timeout))
	}
	err := c.conn.WriteMessage(opcode, payload)
	if timeout > 0 {
		_ = c.conn.NetConn().SetWriteDeadline(time.Time{})
	}
	return err
}

// SendBinary sends binary messages prefixed with a 2-byte prefix.
func (c *WebsocketClient) SendBinary(prefix string, payload []byte) error {
	if c.conn == nil {
		return fmt.Errorf("connection is nil")
	}
	if len(prefix) != 2 {
		return fmt.Errorf("prefix must be 2 bytes")
	}
	data := make([]byte, 2+len(payload))
	copy(data[0:2], prefix)
	copy(data[2:], payload)
	return c.writeMessage(gws.OpcodeBinary, data)
}
