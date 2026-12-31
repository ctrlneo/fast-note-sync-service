package mcp_router

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/haierkeys/fast-note-sync-service/pkg/code"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMCPAuthAndPermissionsFailClosed(t *testing.T) {
	// Missing UID must return 0 (never fallback to UID 1)
	assert.Equal(t, int64(0), getUIDFromContext(context.Background()))

	// checkPermission must fail when UID is missing, even if scope were wildcard
	ctxNoUID := context.WithValue(context.Background(), "scope", "p:mcp c:* f:*")
	err := checkPermission(ctxNoUID, "note_r")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "unauthorized")

	// Authenticated UID with matching MCP scope passes
	ctxValid := context.WithValue(ctxNoUID, "uid", int64(7))
	ctxValid = context.WithValue(ctxValid, "client_type", "MCPClient")
	assert.NoError(t, checkPermission(ctxValid, "note_r"))

	// Restricted scope rejects write operation
	ctxReadOnly := context.WithValue(context.Background(), "uid", int64(7))
	ctxReadOnly = context.WithValue(ctxReadOnly, "scope", "p:mcp c:* f:note_r")
	ctxReadOnly = context.WithValue(ctxReadOnly, "client_type", "MCPClient")
	assert.NoError(t, checkPermission(ctxReadOnly, "note_r"))
	assert.Error(t, checkPermission(ctxReadOnly, "note_w"))

	// Vault allowlist enforced
	ctxVault := context.WithValue(ctxValid, "vaults", "work")
	assert.NoError(t, checkVaultAccess(ctxVault, "work"))
	assert.Error(t, checkVaultAccess(ctxVault, "private"))
}

func TestLimitMCPRequestBody_RejectsOversizedPayload(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)

	oversized := bytes.Repeat([]byte("x"), int(maxMCPRequestBodyBytes)+128)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/mcp", bytes.NewReader(oversized))

	limitMCPRequestBody(c)
	_, err := io.ReadAll(c.Request.Body)
	var maxBytesErr *http.MaxBytesError
	assert.True(t, errors.As(err, &maxBytesErr), "expected http.MaxBytesError, got %v", err)
}

func TestMCPToolError_RedactsInternalErrorsInReleaseMode(t *testing.T) {
	prevMode := gin.Mode()
	t.Cleanup(func() { gin.SetMode(prevMode) })
	gin.SetMode(gin.ReleaseMode)

	textOf := func(res *mcp.CallToolResult) string {
		require.NotNil(t, res)
		require.True(t, res.IsError)
		require.NotEmpty(t, res.Content)
		tc, ok := res.Content[0].(mcp.TextContent)
		require.True(t, ok)
		return tc.Text
	}

	rawRes := mcpToolError(nil, "file_write", errors.New("open /fast-note-sync/storage/temp/abc: permission denied"))
	rawText := textOf(rawRes)
	assert.Equal(t, "internal server error", rawText)
	assert.NotContains(t, rawText, "/fast-note-sync")

	dbRes := mcpToolError(nil, "note_list", code.ErrorDBQuery.WithDetails("sqlite3: database disk image is malformed"))
	dbText := textOf(dbRes)
	assert.Contains(t, dbText, `"code":301`)
	assert.NotContains(t, dbText, "sqlite3")
	assert.NotContains(t, dbText, "details")

	occRes := mcpToolError(nil, "note_mutation", code.ErrorNoteRevisionConflict.WithData(map[string]any{"revision": 5}))
	occText := textOf(occRes)
	assert.Contains(t, occText, `"code":452`)
	assert.Contains(t, occText, `"revision":5`)
}
