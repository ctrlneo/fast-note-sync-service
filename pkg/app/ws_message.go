package app

import (
	"context"
	"io"
	"strings"
	"time"

	"github.com/haierkeys/fast-note-sync-service/pkg/code"
	"github.com/lxzan/gws"
	"go.uber.org/zap"
)

func (w *WebsocketServer) OnOpen(conn *gws.Conn) {
	log(LogInfo, "WS Client Connect", zap.Int("Count", w.clientCount()))
	_ = conn.SetDeadline(time.Now().Add(w.config.PingWait * time.Second))
}

func isNormalDisconnectError(err error) bool {
	if err == nil {
		return true
	}
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return true
	}
	errStr := err.Error()
	return strings.Contains(errStr, "connection reset") ||
		strings.Contains(errStr, "broken pipe") ||
		strings.Contains(errStr, "i/o timeout") ||
		strings.Contains(errStr, "closed network connection") ||
		strings.Contains(errStr, "unexpected EOF")
}

func (w *WebsocketServer) OnClose(conn *gws.Conn, err error) {
	defer w.connWg.Done()

	c := w.GetClient(conn)
	if c == nil {
		return
	}

	c.cancelContext()
	w.RemoveClient(conn)

	logLevel := LogInfo
	if err != nil && !isNormalDisconnectError(err) {
		logLevel = LogError
	}

	if user := c.GetUser(); user != nil {
		select {
		case c.done <- struct{}{}:
		default:
		}
		log(logLevel, "WS User Leave", zap.String("uid", user.ID), zap.String("traceID", c.TraceID), zap.Error(err))
		w.RemoveUserClient(c)
		w.cleanupStaleSessions(user.ID, 10*time.Minute)
	} else {
		log(logLevel, "WS Client Leave (Unauth)", zap.String("traceID", c.TraceID), zap.Error(err))
	}

	if diffMergeCount := c.ClearAllDiffMergePaths(); diffMergeCount > 0 {
		log(LogInfo, "OnClose: cleared DiffMergePaths on disconnect",
			zap.Int("count", diffMergeCount),
			zap.String("traceID", c.TraceID))
	}

	log(LogInfo, "WS Client Leave", zap.Int("Count", w.clientCount()), zap.String("traceID", c.TraceID))
}

func (w *WebsocketServer) OnPing(socket *gws.Conn, payload []byte) {
	_ = socket.SetDeadline(time.Now().Add(w.config.PingWait * time.Second))
	_ = socket.WritePong(nil)
}

func (w *WebsocketServer) OnPong(socket *gws.Conn, payload []byte) {
	_ = socket.SetDeadline(time.Now().Add(w.config.PingWait * time.Second))
	if c := w.GetClient(socket); c != nil {
		c.lastPongAt.Store(time.Now().Unix())
	}
}

func (w *WebsocketServer) OnMessage(conn *gws.Conn, message *gws.Message) {
	defer message.Close()
	if message.Opcode != gws.OpcodeText && message.Opcode != gws.OpcodeBinary {
		return
	}
	if message.Data.String() == "close" {
		_ = conn.WriteClose(1000, []byte("ClientClose"))
		return
	}

	if !w.beginHandler() {
		return
	}
	defer w.endHandler()

	c := w.GetClient(conn)
	if c == nil {
		return
	}

	_ = conn.SetDeadline(time.Now().Add(w.config.PingWait * time.Second))

	if message.Opcode == gws.OpcodeBinary {
		w.handleBinaryMessage(c, message.Data.Bytes())
		return
	}

	messageStr := message.Data.String()
	index := strings.Index(messageStr, "|")
	if index == -1 {
		log(LogError, "WS OnMessage", zap.String("type", "Illegal message type"), zap.String("uid", clientUIDString(c)))
		return
	}

	msg := WebSocketMessage{
		Type: messageStr[:index],
		Data: []byte(messageStr[index+1:]),
	}
	w.dispatchMessage(c, &msg, "WS Unknown Message")
}

func (w *WebsocketServer) handleBinaryMessage(c *WebsocketClient, data []byte) {
	if len(data) < 2 {
		log(LogError, "WS OnMessage Binary too short", zap.String("uid", clientUIDString(c)))
		return
	}
	prefix := string(data[:2])
	payload := data[2:]

	// Deep copy payload so gws can safely recycle the underlying buffer during async handling.
	payloadCopy := make([]byte, len(payload))
	copy(payloadCopy, payload)

	if handler, ok := w.binaryHandlers[prefix]; ok {
		if !c.Principal().IsAuthenticated() {
			log(LogWarn, "WS OnMessage Binary Unauthenticated", zap.String("prefix", prefix))
			c.ToResponse(code.ErrorNotUserAuthToken)
			return
		}
		if c.IsKicked() {
			log(LogWarn, "WS OnMessage Binary Kicked", zap.String("prefix", prefix), zap.String("uid", clientUIDString(c)))
			c.ToResponse(code.ErrorInvalidUserAuthToken)
			return
		}
		if c.IsTokenExpired() {
			log(LogWarn, "WS OnMessage Binary Token Expired", zap.String("prefix", prefix), zap.String("uid", clientUIDString(c)))
			c.ToResponse(code.ErrorTokenExpired)
			if c.conn != nil {
				_ = c.conn.WriteClose(1000, []byte("TokenExpired"))
			}
			return
		}
		if !w.beginHandler() {
			return
		}
		connCtx := c.Context()
		// Pass context.WithoutCancel(connCtx) to SubmitTaskAsync so workerpool always invokes
		// the closure and runs defer w.endHandler() even if the connection disconnects while queued;
		// cancellation is checked immediately inside the closure against connCtx.
		err := w.app.SubmitTaskAsync(context.WithoutCancel(connCtx), func(_ context.Context) error {
			defer w.endHandler()
			select {
			case <-connCtx.Done():
				return connCtx.Err()
			default:
			}
			p := c.Principal()
			if !p.IsAuthenticated() {
				c.ToResponse(code.ErrorNotUserAuthToken)
				return nil
			}
			if c.IsKicked() {
				c.ToResponse(code.ErrorInvalidUserAuthToken)
				return nil
			}
			if c.IsTokenExpired() {
				c.ToResponse(code.ErrorTokenExpired)
				if c.conn != nil {
					_ = c.conn.WriteClose(1000, []byte("TokenExpired"))
				}
				return nil
			}
			if !p.Can("ws", "file_w") {
				log(LogWarn, "WS OnMessage Binary Permission Denied", zap.String("prefix", prefix), zap.String("uid", clientUIDString(c)))
				c.ToResponse(code.ErrorAuthTokenScopeRestricted.WithDetails("Permission denied: binary " + prefix))
				return nil
			}
			handler(c, payloadCopy)
			return nil
		})
		if err != nil {
			w.endHandler()
			log(LogError, "WS OnMessage Worker Pool error",
				zap.String("prefix", prefix),
				zap.String("uid", clientUIDString(c)),
				zap.Error(err))
			c.ToResponse(code.ErrorServerBusy)
		}
		return
	}

	if prefix == "pb" {
		if c.GetUser() == nil || !c.acceptsProtobuf() {
			log(LogWarn, "WS OnMessage received Protobuf without authenticated negotiation", zap.String("uid", clientUIDString(c)))
			return
		}
		if w.EnvelopeDecoder == nil {
			log(LogError, "WS OnMessage EnvelopeDecoder is nil", zap.String("uid", clientUIDString(c)))
			return
		}
		action, innerPayload, err := w.EnvelopeDecoder(payloadCopy)
		if err != nil {
			log(LogError, "WS OnMessage Protobuf Envelope decode failed", zap.Error(err), zap.String("uid", clientUIDString(c)))
			return
		}
		msg := WebSocketMessage{
			Type:       action,
			Data:       innerPayload,
			IsProtobuf: true,
		}
		w.dispatchMessage(c, &msg, "WS Unknown Message (Protobuf)")
		return
	}

	log(LogWarn, "WS OnMessage Unknown Binary Prefix", zap.String("prefix", prefix))
}

func (w *WebsocketServer) dispatchMessage(c *WebsocketClient, msg *WebSocketMessage, unknownLogMsg string) {
	if noAuthHandler, exists := w.noAuthHandlers[msg.Type]; exists {
		noAuthHandler(c, msg)
		return
	}

	for _, interceptor := range w.interceptors {
		if !interceptor(c, msg) {
			return
		}
	}

	if handler, exists := w.handlers[msg.Type]; exists {
		handler(c, msg)
		return
	}
	log(LogError, unknownLogMsg, zap.String("Type", msg.Type), zap.String("uid", clientUIDString(c)))
}
