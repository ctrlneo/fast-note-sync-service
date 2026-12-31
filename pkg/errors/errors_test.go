package errors

import (
	"encoding/json"
	stderrors "errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/haierkeys/fast-note-sync-service/pkg/code"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestErrorResponse_RedactsInternalErrorsInReleaseMode(t *testing.T) {
	prevMode := gin.Mode()
	t.Cleanup(func() { gin.SetMode(prevMode) })
	gin.SetMode(gin.ReleaseMode)

	t.Run("unknown error hides raw error text", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)

		ErrorResponse(c, stderrors.New("sqlite3: no such table: private_users"))

		assert.Equal(t, http.StatusOK, w.Code)
		assert.NotContains(t, w.Body.String(), "sqlite3")
		assert.NotContains(t, w.Body.String(), "private_users")

		var resp AppError
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		assert.Equal(t, code.ErrorServerInternal.Code(), resp.Code)
		assert.Empty(t, resp.Details)
	})

	t.Run("AppError cause is not leaked and caller struct is not mutated", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)

		appErr := NewAppError(code.ErrorServerInternal, stderrors.New("open /fast-note-sync/storage/db.sqlite3: permission denied"))
		ErrorResponse(c, appErr)

		assert.NotContains(t, w.Body.String(), "/fast-note-sync/storage")
		assert.Empty(t, appErr.Details, "caller AppError.Details must not be mutated")
	})

	t.Run("internal code.Code details are redacted", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)

		ErrorResponse(c, code.ErrorDBQuery.WithDetails("database is locked: /fast-note-sync/storage/database/db.sqlite3"))

		assert.NotContains(t, w.Body.String(), "database is locked")
		assert.NotContains(t, w.Body.String(), "db.sqlite3")

		var resp AppError
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		assert.Equal(t, code.ErrorDBQuery.Code(), resp.Code)
		assert.Empty(t, resp.Details)
	})

	t.Run("validation code.Code details are preserved", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)

		ErrorResponse(c, code.ErrorInvalidParams.WithDetails("vault is required"))

		var resp AppError
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		assert.Equal(t, code.ErrorInvalidParams.Code(), resp.Code)
		assert.Equal(t, []string{"vault is required"}, resp.Details)
	})
}
