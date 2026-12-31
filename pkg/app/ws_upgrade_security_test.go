package app

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
)

func TestWebsocketServer_NonUpgradeRequestDoesNotLeakGWS(t *testing.T) {
	prevMode := gin.Mode()
	t.Cleanup(func() { gin.SetMode(prevMode) })
	gin.SetMode(gin.ReleaseMode)

	wss := NewWebsocketServer(WSConfig{}, &stubWSAppContainer{})
	r := gin.New()
	r.GET("/api/user/sync", wss.Run())

	cases := []struct {
		name    string
		headers map[string]string
	}{
		{name: "plain GET", headers: nil},
		{name: "wrong version", headers: map[string]string{
			"Upgrade":               "websocket",
			"Connection":            "Upgrade",
			"Sec-WebSocket-Version": "8",
			"Sec-WebSocket-Key":     "dGhlIHNhbXBsZSBub25jZQ==",
		}},
		{name: "missing key", headers: map[string]string{
			"Upgrade":               "websocket",
			"Connection":            "Upgrade",
			"Sec-WebSocket-Version": "13",
		}},
		{name: "missing connection upgrade", headers: map[string]string{
			"Upgrade":               "websocket",
			"Sec-WebSocket-Version": "13",
			"Sec-WebSocket-Key":     "dGhlIHNhbXBsZSBub25jZQ==",
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/api/user/sync", nil)
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			r.ServeHTTP(w, req)

			assert.Equal(t, http.StatusBadRequest, w.Code)
			assert.Equal(t, "WebSocket upgrade required", w.Body.String())
			assert.NotContains(t, w.Body.String(), "gws")
		})
	}
}

func TestWebsocketClient_BindAndValidMessage_RedactsProtobufDecodeError(t *testing.T) {
	wss := NewWebsocketServer(WSConfig{}, &stubWSAppContainer{})
	wss.ProtobufDecoder = func(action string, data []byte, obj any) (bool, error) {
		return false, errors.New("proto: wire field 7 invalid varint in internal.SecretMessage")
	}
	client := &WebsocketClient{Server: wss}
	var dst struct{}

	ok, errs := client.BindAndValidMessage(&WebSocketMessage{
		Type:       "NoteModify",
		Data:       []byte{0xff},
		IsProtobuf: true,
	}, &dst)

	assert.False(t, ok)
	assert.Equal(t, "Invalid protobuf message format", errs.ErrorsToString())
	assert.NotContains(t, errs.ErrorsToString(), "SecretMessage")
}
