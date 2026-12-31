package app

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	ut "github.com/go-playground/universal-translator"
	"github.com/haierkeys/fast-note-sync-service/pkg/timex"
	"github.com/lxzan/gws"
	"go.uber.org/zap"
	"golang.org/x/sync/singleflight"
)

type ConnStorage = map[*gws.Conn]*WebsocketClient

// AppContainer defines App Container interface, used to decouple pkg/app and internal/app.
type AppContainer interface {
	Logger() *zap.Logger
	SubmitTask(ctx context.Context, task func(context.Context) error) error
	SubmitTaskAsync(ctx context.Context, task func(context.Context) error) error
	Version() VersionInfo
	CheckVersion(pluginVersion string) CheckVersionInfo
	Validator() ValidatorInterface
	IsReturnSuccess() bool
	GetAuthTokenKey() string
	IsProductionMode() bool
	GetTokenService() any
	SyncChunkNums() (up int, down int)
	PipelineWindows() (up int, down int)
}

// ValidatorInterface validator interface
type ValidatorInterface interface {
	ValidateStruct(obj interface{}) error
}

type WebsocketServer struct {
	app                AppContainer // App Container (Required)
	handlers           map[string]func(*WebsocketClient, *WebSocketMessage)
	noAuthHandlers     map[string]func(*WebsocketClient, *WebSocketMessage)
	interceptors       []func(*WebsocketClient, *WebSocketMessage) bool
	userVerifyHandler  func(*WebsocketClient, int64) (*UserSelectEntity, error)
	tokenVerifyHandler func(ctx context.Context, uid int64, tokenID int64, nonce string, reqClientType, reqClientName, reqClientVersion, reqUserAgent, reqIP string) (string, string, time.Time, error)
	binaryHandlers     map[string]func(*WebsocketClient, []byte)
	clients            ConnStorage
	userClients        map[string]ConnStorage
	connWg             sync.WaitGroup
	handlerWg          sync.WaitGroup // Tracks in-flight WS message handlers and async binary chunk tasks
	shutdownMu         sync.RWMutex   // Guards closing flag with handlerWg.Add/Wait ordering
	closing            bool           // Set in CloseAllConnections to stop admitting new handlers before draining
	mu                 sync.RWMutex
	authEpoch          atomic.Uint64 // Monotonic token-policy epoch incremented on KickToken/UpdateTokenScope
	upOnce             sync.Once
	up                 *gws.Upgrader
	config             *WSConfig
	// Global session management (UID -> SessionID -> Session)
	binaryChunkSessions map[string]map[string]any
	sessionsMu          sync.RWMutex
	EnvelopeDecoder     func(data []byte) (string, []byte, error)
	ProtobufDecoder     func(action string, data []byte, obj any) (bool, error)
	ProtobufEncoder     func(action string, res *Res) ([]byte, error)
}

// NewWebsocketServer creates WebSocket server instance.
func NewWebsocketServer(c WSConfig, app AppContainer) *WebsocketServer {
	if app == nil {
		panic("AppContainer is required for WebsocketServer")
	}
	if c.PingInterval == 0 {
		c.PingInterval = WSPingInterval
	}
	if c.PingWait == 0 {
		c.PingWait = WSPingWait
	}

	SetWSLogger(app.Logger())
	SetWSProductionMode(app.IsProductionMode())

	wss := &WebsocketServer{
		app:                 app,
		handlers:            make(map[string]func(*WebsocketClient, *WebSocketMessage)),
		noAuthHandlers:      make(map[string]func(*WebsocketClient, *WebSocketMessage)),
		interceptors:        make([]func(*WebsocketClient, *WebSocketMessage) bool, 0),
		binaryHandlers:      make(map[string]func(*WebsocketClient, []byte)),
		clients:             make(ConnStorage),
		userClients:         make(map[string]ConnStorage),
		config:              &c,
		binaryChunkSessions: make(map[string]map[string]any),
	}

	wss.UseWithoutAuth("Authorization", wss.Authorization)
	wss.UseWithoutAuth("ClientInfo", wss.ClientInfo)

	return wss
}

// App gets App Container.
func (w *WebsocketServer) App() AppContainer {
	return w.app
}

// Upgrade initializes the shared gws.Upgrader exactly once (concurrency-safe).
func (w *WebsocketServer) Upgrade() {
	w.upOnce.Do(func() {
		w.up = gws.NewUpgrader(w, &w.config.GWSOption)
	})
}

// isValidWebSocketUpgradeRequest checks RFC 6455 handshake preconditions before
// invoking gws.Upgrader.Upgrade so non-WebSocket HTTP probes receive a generic
// 400 response without exposing the underlying "gws:" library error string.
func isValidWebSocketUpgradeRequest(r *http.Request) bool {
	if r == nil || r.Method != http.MethodGet {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return false
	}
	if strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version")) != "13" {
		return false
	}
	if strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key")) == "" {
		return false
	}
	for _, connVal := range r.Header.Values("Connection") {
		for _, token := range strings.Split(connVal, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
				return true
			}
		}
	}
	return false
}

// Run returns the Gin handler that upgrades HTTP requests to WebSocket connections.
func (w *WebsocketServer) Run() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !isValidWebSocketUpgradeRequest(c.Request) {
			c.String(http.StatusBadRequest, "WebSocket upgrade required")
			return
		}
		w.Upgrade()
		socket, err := w.up.Upgrade(c.Writer, c.Request)
		if err != nil {
			log(LogError, "WS Start err", zap.Error(err))
			return
		}

		traceID := extractOrGenerateTraceID(c)
		// Snapshot all HTTP upgrade attributes synchronously before Run returns and Gin recycles *gin.Context.
		reqClientType := c.GetHeader("x-client")
		if reqClientType == "" {
			reqClientType = c.Query("client")
		}
		var trans ut.Translator
		if v := c.Value("trans"); v != nil {
			trans, _ = v.(ut.Translator)
		}

		client := &WebsocketClient{
			conn:          socket,
			done:          make(chan struct{}),
			app:           w.app,
			Server:        w,
			Ctx:           c.Copy(),
			SF:            new(singleflight.Group),
			StartTime:     timex.Now(),
			remoteAddr:    c.ClientIP(),
			reqClientType: reqClientType,
			userAgent:     c.GetHeader("User-Agent"),
			trans:         trans,
		}

		// Connection was just created and not yet published to other goroutines.
		client.clientType = c.Query("client")
		client.clientName = c.Query("clientName")
		client.clientVersion = c.Query("clientVersion")
		client.Protocol = c.Query("protocol")

		if pv, err := strconv.Atoi(c.Query("pv")); err == nil {
			client.ProtoVersion = pv
		}
		client.PbEnabled = c.Query("pb") == "1"

		lang := c.Query("lang")
		if lang == "" {
			lang = c.GetHeader("lang")
		}
		client.Lang = strings.ToLower(strings.ReplaceAll(lang, "-", "_"))

		client.initContext(traceID)

		w.AddClient(client)
		w.connWg.Add(1)
		log(LogInfo, "WS Start",
			zap.String("type", "ReadLoop"),
			zap.String("traceID", traceID),
			zap.String("client", client.ClientType()),
			zap.String("clientName", client.ClientName()),
			zap.String("clientVersion", client.ClientVersion()),
		)
		go socket.ReadLoop()
	}
}

func (w *WebsocketServer) Use(action string, handler func(*WebsocketClient, *WebSocketMessage)) {
	w.handlers[action] = handler
}

func (w *WebsocketServer) UseWithoutAuth(action string, handler func(*WebsocketClient, *WebSocketMessage)) {
	w.noAuthHandlers[action] = handler
}

func (w *WebsocketServer) UseInterceptor(interceptor func(*WebsocketClient, *WebSocketMessage) bool) {
	w.interceptors = append(w.interceptors, interceptor)
}

func (w *WebsocketServer) GetHandler(action string) (func(*WebsocketClient, *WebSocketMessage), bool) {
	h, ok := w.handlers[action]
	return h, ok
}

func (w *WebsocketServer) UseUserVerify(handler func(*WebsocketClient, int64) (*UserSelectEntity, error)) {
	w.userVerifyHandler = handler
}

func (w *WebsocketServer) UseTokenVerify(handler func(ctx context.Context, uid int64, tokenID int64, nonce string, reqClientType, reqClientName, reqClientVersion, reqUserAgent, reqIP string) (string, string, time.Time, error)) {
	w.tokenVerifyHandler = handler
}

func (w *WebsocketServer) UseBinary(prefix string, handler func(*WebsocketClient, []byte)) {
	if len(prefix) != 2 {
		panic("binary message prefix must be 2 characters")
	}
	w.binaryHandlers[prefix] = handler
}

// GetClients returns information of all currently connected WebSocket clients.
func (w *WebsocketServer) GetClients() []WSClientInfo {
	w.mu.RLock()
	defer w.mu.RUnlock()
	clients := make([]WSClientInfo, 0, len(w.clients))
	for _, c := range w.clients {
		info := WSClientInfo{
			ClientName:    c.ClientName(),
			ClientType:    c.ClientType(),
			ClientVersion: c.ClientVersion(),
			PlatformInfo:  c.ClientPlatform(),
			RemoteAddr:    c.remoteAddr,
			StartTime:     c.StartTime,
			TraceID:       c.TraceID,
			TokenID:       c.TokenID,
		}
		if user := c.GetUser(); user != nil {
			info.UID = user.ID
			info.Nickname = user.Nickname
		}
		clients = append(clients, info)
	}
	return clients
}

// KickClient closes a WebSocket connection by TraceID.
func (w *WebsocketServer) KickClient(traceID string) bool {
	w.mu.RLock()
	client, ok := w.clientsByTraceID(traceID)
	w.mu.RUnlock()

	if !ok {
		return false
	}
	if client.conn != nil {
		_ = client.conn.WriteClose(1000, []byte("kicked by admin"))
	}
	return true
}

func (w *WebsocketServer) clientsByTraceID(traceID string) (*WebsocketClient, bool) {
	for _, c := range w.clients {
		if c.TraceID == traceID {
			return c, true
		}
	}
	return nil, false
}

func (w *WebsocketServer) GetClient(conn *gws.Conn) *WebsocketClient {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.clients[conn]
}

func (w *WebsocketServer) AddClient(c *WebsocketClient) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.clients[c.conn] = c
}

func (w *WebsocketServer) RemoveClient(conn *gws.Conn) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.clients, conn)
}

func (w *WebsocketServer) clientCount() int {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return len(w.clients)
}

func (w *WebsocketServer) AddUserClient(c *WebsocketClient) ConnStorage {
	w.mu.Lock()
	defer w.mu.Unlock()
	uid := c.User.ID
	if _, ok := w.userClients[uid]; !ok {
		w.userClients[uid] = make(ConnStorage)
	}
	w.userClients[uid][c.conn] = c
	return w.userClients[uid]
}

func (w *WebsocketServer) RemoveUserClient(c *WebsocketClient) {
	user := c.GetUser()
	if user == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if clients, ok := w.userClients[user.ID]; ok {
		delete(clients, c.conn)
		if len(clients) == 0 {
			delete(w.userClients, user.ID)
		}
	}
	log(LogInfo, "WS Client Remove", zap.Int("userCount", len(w.clients)))
}

// beginHandler admits a WS message handler or async binary chunk task if the server is not shutting down.
func (w *WebsocketServer) beginHandler() bool {
	w.shutdownMu.RLock()
	if w.closing {
		w.shutdownMu.RUnlock()
		return false
	}
	w.handlerWg.Add(1)
	w.shutdownMu.RUnlock()
	return true
}

func (w *WebsocketServer) endHandler() {
	w.handlerWg.Done()
}

// CloseAllConnections stops admitting new WS handlers and sends a close frame to all active connections.
func (w *WebsocketServer) CloseAllConnections() {
	w.shutdownMu.Lock()
	w.closing = true
	w.shutdownMu.Unlock()

	w.mu.RLock()
	clients := make([]*WebsocketClient, 0, len(w.clients))
	for _, c := range w.clients {
		clients = append(clients, c)
	}
	w.mu.RUnlock()

	for _, c := range clients {
		if c.conn != nil {
			_ = c.conn.WriteClose(1001, []byte("server shutting down"))
		}
	}
}

// WaitAllClosed waits for all WebSocket connections to close (OnClose completed)
// and all admitted in-flight WS message handlers / async binary chunk tasks to finish.
func (w *WebsocketServer) WaitAllClosed(timeout time.Duration) {
	done := make(chan struct{})
	go func() {
		w.connWg.Wait()
		w.handlerWg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(timeout):
		log(LogWarn, "WaitAllClosed: timeout waiting for WebSocket connections and handlers to close",
			zap.Int("remaining", w.clientCount()))
	}
}
