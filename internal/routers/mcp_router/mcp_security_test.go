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
	"github.com/stretchr/testify/assert"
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
