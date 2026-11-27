package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPrincipal_CanAndVaultAccess(t *testing.T) {
	p := Principal{
		UID:             42,
		TokenID:         9,
		Scope:           "p:rest,ws c:obsidian* f:note_r,file_rw",
		Vaults:          "work,personal",
		ClientType:      "obsidianPlugin",
		IssueType:       2,
		TokenClientType: "obsidian",
	}

	assert.True(t, p.IsAuthenticated())
	assert.True(t, p.HasVaultRestriction())
	assert.True(t, p.CanAccessVault("work"))
	assert.True(t, p.CanAccessVault("personal"))
	assert.False(t, p.CanAccessVault("secret"))
	assert.False(t, p.CanAccessVault(""), "restricted principal must fail closed on empty vault")

	assert.True(t, p.Can("rest", "note_r"))
	assert.False(t, p.Can("rest", "note_w"))
	assert.True(t, p.Can("ws", "file_w"))
	assert.False(t, p.Can("mcp", "note_r"))
	assert.True(t, p.CanAny("rest", "note_w", "file_r"))
	assert.False(t, p.CanAny("rest", "note_w", "config_r"))
	assert.False(t, p.IsWebGUILoginToken())

	webguiLogin := Principal{UID: 1, IssueType: 1, TokenClientType: "webgui"}
	assert.True(t, webguiLogin.IsWebGUILoginToken())
	assert.False(t, webguiLogin.HasVaultRestriction())
	assert.True(t, webguiLogin.CanAccessVault("any-vault"))

	// Regression: whitespace-only Vaults must remain restricted (fail-closed), matching util.VerifyVaultAccess.
	whitespaceVaults := Principal{UID: 1, Vaults: "   "}
	assert.True(t, whitespaceVaults.HasVaultRestriction())
	assert.False(t, whitespaceVaults.CanAccessVault("work"))
	assert.False(t, whitespaceVaults.CanAccessVault(""))
}

func TestPrincipal_ContextAndGinRoundTrip(t *testing.T) {
	p := Principal{UID: 7, TokenID: 3, Scope: "p:mcp f:note_r", Vaults: "v1", ClientType: "mcp"}
	ctx := WithPrincipal(context.Background(), p)

	got, ok := PrincipalFromContext(ctx)
	require.True(t, ok)
	assert.Equal(t, p, got)

	// Legacy fallback from Gin context
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/note", nil)
	c.Request.Header.Set("x-client", "webgui")
	c.Set("user_token", &UserEntity{UID: 11, TokenID: 5})
	c.Set("vaults", "alpha")
	c.Set("scope", "p:rest f:note_r")
	c.Set("token_issue_type", 1)
	c.Set("token_client_type", "webgui")

	ginP, ok := PrincipalFromGin(c)
	require.True(t, ok)
	assert.Equal(t, int64(11), ginP.UID)
	assert.Equal(t, int64(5), ginP.TokenID)
	assert.Equal(t, "alpha", ginP.Vaults)
	assert.Equal(t, "webgui", ginP.ClientType)
	assert.True(t, ginP.IsWebGUILoginToken())

	// Explicit SetPrincipal takes precedence and propagates to Request.Context
	SetPrincipal(c, p)
	gotFromGin, ok := PrincipalFromGin(c)
	require.True(t, ok)
	assert.Equal(t, p, gotFromGin)
	gotFromReqCtx, ok := PrincipalFromContext(c.Request.Context())
	require.True(t, ok)
	assert.Equal(t, p, gotFromReqCtx)
}

func TestClientInfo_ContextResolution(t *testing.T) {
	ctx := WithClientInfo(context.Background(), ClientInfo{Type: "rest", Name: "Mac", Version: "2.0"})
	cType, cName, cVer := ResolveClientInfo(ctx, "fallback", "fb", "0.1")
	assert.Equal(t, "rest", cType)
	assert.Equal(t, "Mac", cName)
	assert.Equal(t, "2.0", cVer)

	// Fallback when context has no ClientInfo
	cType, cName, cVer = ResolveClientInfo(context.Background(), "fallback", "fb", "0.1")
	assert.Equal(t, "fallback", cType)
	assert.Equal(t, "fb", cName)
	assert.Equal(t, "0.1", cVer)
}
