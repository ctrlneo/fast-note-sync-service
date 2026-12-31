package middleware

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/haierkeys/fast-note-sync-service/pkg/app"
	"github.com/haierkeys/fast-note-sync-service/pkg/code"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestRecoveryWithLogger_RedactsPanicDetailsInReleaseMode(t *testing.T) {
	prevMode := gin.Mode()
	t.Cleanup(func() { gin.SetMode(prevMode) })
	gin.SetMode(gin.ReleaseMode)

	r := gin.New()
	r.Use(RecoveryWithLogger(zap.NewNop()))
	r.GET("/panic-err", func(c *gin.Context) {
		panic(errors.New("open /fast-note-sync/storage/secret.db: permission denied"))
	})
	r.GET("/panic-str", func(c *gin.Context) {
		panic("internal secret panic string")
	})

	for _, path := range []string{"/panic-err", "/panic-str"} {
		t.Run(path, func(t *testing.T) {
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, path, nil)
			r.ServeHTTP(w, req)

			assert.NotContains(t, w.Body.String(), "secret")
			assert.NotContains(t, w.Body.String(), "/fast-note-sync")

			var res app.Res
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &res))
			assert.Equal(t, code.ErrorServerInternal.Code(), res.Code)
			assert.Nil(t, res.Details)
		})
	}
}

func TestResponseToResponse_RedactsInternalCodeDetailsInReleaseMode(t *testing.T) {
	prevMode := gin.Mode()
	t.Cleanup(func() { gin.SetMode(prevMode) })
	gin.SetMode(gin.ReleaseMode)

	t.Run("redacts ErrorDBQuery details", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		app.NewResponse(c).ToResponse(code.ErrorDBQuery.WithDetails("SQLITE_BUSY: /fast-note-sync/storage/db.sqlite3"))

		assert.NotContains(t, w.Body.String(), "SQLITE_BUSY")
		var res app.Res
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &res))
		assert.Equal(t, code.ErrorDBQuery.Code(), res.Code)
		assert.Nil(t, res.Details)
	})

	t.Run("preserves ErrorInvalidParams details", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		app.NewResponse(c).ToResponse(code.ErrorInvalidParams.WithDetails("vault is required"))

		var res app.Res
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &res))
		assert.Equal(t, code.ErrorInvalidParams.Code(), res.Code)
		assert.Equal(t, "vault is required", res.Details)
	})
}
