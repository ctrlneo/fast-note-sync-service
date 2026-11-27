package app

import (
	"context"
	"fmt"
	"sync/atomic"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/haierkeys/fast-note-sync-service/pkg/logger"
	"go.uber.org/zap"
)

type LogType string

const (
	WSPingInterval         = 25
	WSPingWait             = 60
	WSPingWriteTimeout     = 10      // WritePing write timeout (seconds), must < PingInterval // WritePing 写超时（秒），需小于 PingInterval
	LogInfo        LogType = "info"
	LogError       LogType = "error"
	LogWarn        LogType = "warn"
	LogDebug       LogType = "debug"
)

// traceIDKeyType used to store Trace ID in context
// traceIDKeyType 用于在 context 中存储 Trace ID
type traceIDKeyType struct{}

// TraceIDKey is the key to store Trace ID in context
// TraceIDKey 是 context 中存储 Trace ID 的 key
var TraceIDKey = traceIDKeyType{}

// GetTraceID gets Trace ID from context
// GetTraceID 从 context 中获取 Trace ID
func GetTraceID(ctx context.Context) string {
	if traceID, ok := ctx.Value(TraceIDKey).(string); ok {
		return traceID
	}
	return ""
}

func generateTraceID() string {
	return uuid.New().String()
}

func extractOrGenerateTraceID(c *gin.Context) string {
	if traceID := c.GetHeader("X-Trace-ID"); traceID != "" {
		return traceID
	}
	if traceID := c.GetHeader("X-Request-ID"); traceID != "" {
		return traceID
	}
	return generateTraceID()
}

// wsLoggerPtr stores the logger used by WebSocket module (injected via App Container).
var wsLoggerPtr atomic.Pointer[zap.Logger]

// wsProductionModeFlag marks whether it is production mode (injected via App Container).
var wsProductionModeFlag atomic.Bool

// SetWSLogger sets the logger for WebSocket module
// SetWSLogger 设置 WebSocket 模块的日志器
func SetWSLogger(l *zap.Logger) {
	wsLoggerPtr.Store(l)
}

func getWSLogger() *zap.Logger {
	return wsLoggerPtr.Load()
}

// SetWSProductionMode sets the production mode flag for WebSocket module
// SetWSProductionMode 设置 WebSocket 模块的生产模式标记
func SetWSProductionMode(production bool) {
	wsProductionModeFlag.Store(production)
}

func isDevelopmentMode() bool {
	return !wsProductionModeFlag.Load()
}

func log(t LogType, msg string, fields ...zap.Field) {
	l := getWSLogger()
	if l == nil {
		return
	}
	switch t {
	case LogError:
		l.Error(msg, fields...)
	case LogWarn:
		l.Warn(msg, fields...)
	case LogInfo:
		l.Info(msg, fields...)
	case LogDebug:
		l.Debug(msg, fields...)
	}
}

func logWithTraceID(t LogType, traceID string, msg string, fields ...zap.Field) {
	if traceID != "" {
		fields = append([]zap.Field{zap.String("traceId", traceID)}, fields...)
	}
	log(t, msg, fields...)
}

// NoteModifyLog records WebSocket operation logs
// NoteModifyLog 记录 WebSocket 操作日志
func NoteModifyLog(traceID string, uid int64, action string, params ...string) {
	var path, vault string
	if len(params) > 0 {
		path = params[0]
	}
	if len(params) > 1 {
		vault = params[1]
	}

	if l := getWSLogger(); l != nil {
		l.Info("WebSocket action",
			zap.String(logger.FieldTraceID, traceID),
			zap.Int64(logger.FieldUID, uid),
			zap.String(logger.FieldAction, action),
			zap.String(logger.FieldVault, vault),
			zap.String(logger.FieldPath, path),
		)
	}

	if isDevelopmentMode() {
		printColoredLog(uid, action, traceID, vault, path)
	}
}

func printColoredLog(uid int64, action, traceID, vault, path string) {
	str := fmt.Sprintf("[WS] | \033[30;43m %d \033[0m\033[97;44m %s \033[0m", uid, action)

	if traceID != "" && len(traceID) >= 8 {
		str += fmt.Sprintf("\033[90m[%s]\033[0m ", traceID[:8])
	}
	if vault != "" {
		str += fmt.Sprintf("\033[32m %s \033[0m", vault)
	}
	if path != "" {
		str += fmt.Sprintf("\033[32m %s \033[0m", path)
	}

	fmt.Println(str)
}

func clientUIDString(c *WebsocketClient) string {
	if user := c.GetUser(); user != nil && user.ID != "" {
		return user.ID
	}
	return "Guest"
}
