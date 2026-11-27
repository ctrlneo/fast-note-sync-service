package app

import (
	"context"

	"github.com/gin-gonic/gin"
	"github.com/haierkeys/fast-note-sync-service/pkg/util"
)

// Principal represents the authenticated identity and effective authorization policy
// across REST, WebSocket, and MCP entrypoints.
// Principal 表示跨 REST、WebSocket、MCP 入口的统一认证主体与授权策略快照。
type Principal struct {
	UID             int64
	TokenID         int64
	Scope           string
	Vaults          string
	ClientType      string // Effective client type for RBAC matching (e.g. "webgui", "obsidian", "mcp")
	IssueType       int    // Server-side token issue type (1=login, 2=manual API token)
	TokenClientType string // Server-side token bound ClientType
}

// IsAuthenticated reports whether the principal has a valid authenticated user ID.
func (p Principal) IsAuthenticated() bool {
	return p.UID > 0
}

// HasVaultRestriction reports whether this principal is restricted to a subset of vaults.
// Matches util.VerifyVaultAccess semantics: only the exact empty string is unrestricted;
// whitespace-only values remain restricted (fail-closed) to preserve legacy token behavior.
func (p Principal) HasVaultRestriction() bool {
	return p.Vaults != ""
}

// CanAccessVault reports whether the principal may access the named vault.
// Unrestricted principals (empty Vaults) may access any vault; restricted principals
// fail closed when vault is empty or not in their allowlist.
func (p Principal) CanAccessVault(vault string) bool {
	if !p.HasVaultRestriction() {
		return true
	}
	if vault == "" {
		return false
	}
	return util.VerifyVaultAccess(p.Vaults, vault)
}

// Can reports whether the principal's Scope allows protocol + function for its ClientType.
func (p Principal) Can(protocol, function string) bool {
	return VerifyPermissions(p.Scope, protocol, p.ClientType, function)
}

// CanAny reports whether the principal's Scope allows at least one of the listed functions.
func (p Principal) CanAny(protocol string, functions ...string) bool {
	for _, fn := range functions {
		if p.Can(protocol, fn) {
			return true
		}
	}
	return false
}

// IsWebGUILoginToken verifies server-side token attributes required for WebGUI-only endpoints.
func (p Principal) IsWebGUILoginToken() bool {
	return p.IssueType == 1 && MatchWildcard("webgui", p.TokenClientType)
}

// ClientInfo carries per-request calling client metadata for sync logs and note records,
// passed via context.Context instead of cloning service instances per request.
// ClientInfo 承载单次请求的客户端元数据，通过 context.Context 透传，避免按请求克隆 Service。
type ClientInfo struct {
	Type    string
	Name    string
	Version string
}

// IsZero reports whether all ClientInfo fields are empty.
func (ci ClientInfo) IsZero() bool {
	return ci.Type == "" && ci.Name == "" && ci.Version == ""
}

type principalContextKeyType struct{}
type clientInfoContextKeyType struct{}

var (
	principalContextKey  = principalContextKeyType{}
	clientInfoContextKey = clientInfoContextKeyType{}
)

const ginPrincipalKey = "__auth_principal__"

// WithPrincipal attaches a Principal to ctx.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, principalContextKey, p)
}

// PrincipalFromContext retrieves the Principal from ctx.
// Falls back to legacy string context keys ("uid", "scope", "vaults", "client_type")
// when called from legacy tests that did not call WithPrincipal.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	if ctx == nil {
		return Principal{}, false
	}
	if p, ok := ctx.Value(principalContextKey).(Principal); ok {
		return p, true
	}

	// Legacy fallback for isolated unit tests setting bare string keys.
	var p Principal
	var found bool
	if uid, ok := ctx.Value("uid").(int64); ok && uid > 0 {
		p.UID = uid
		found = true
	}
	if scope, ok := ctx.Value("scope").(string); ok && scope != "" {
		p.Scope = scope
		found = true
	}
	if vaults, ok := ctx.Value("vaults").(string); ok && vaults != "" {
		p.Vaults = vaults
		found = true
	}
	if cType, ok := ctx.Value("client_type").(string); ok && cType != "" {
		p.ClientType = cType
	}
	return p, found
}

// SetPrincipal stores p on both Gin context and c.Request.Context().
func SetPrincipal(c *gin.Context, p Principal) {
	if c == nil {
		return
	}
	c.Set(ginPrincipalKey, p)
	if c.Request != nil {
		c.Request = c.Request.WithContext(WithPrincipal(c.Request.Context(), p))
	}
}

// PrincipalFromGin extracts Principal from Gin context (or its Request context),
// with fallback to legacy Gin keys ("user_token", "scope", "vaults", "req_client_type",
// "token_issue_type", "token_client_type") for synthetic test contexts.
func PrincipalFromGin(c *gin.Context) (Principal, bool) {
	if c == nil {
		return Principal{}, false
	}
	if raw, ok := c.Get(ginPrincipalKey); ok {
		if p, ok := raw.(Principal); ok {
			return p, true
		}
	}
	if c.Request != nil {
		if p, ok := c.Request.Context().Value(principalContextKey).(Principal); ok {
			return p, true
		}
	}

	var p Principal
	var found bool
	if raw, ok := c.Get("user_token"); ok {
		if user, ok := raw.(*UserEntity); ok && user != nil {
			p.UID = user.UID
			p.TokenID = user.TokenID
			found = true
		}
	}
	if raw, ok := c.Get("scope"); ok {
		if s, ok := raw.(string); ok {
			p.Scope = s
			found = true
		}
	}
	if raw, ok := c.Get("vaults"); ok {
		if v, ok := raw.(string); ok {
			p.Vaults = v
			found = true
		}
	}
	if raw, ok := c.Get("req_client_type"); ok {
		if rc, ok := raw.(string); ok && rc != "" {
			p.ClientType = rc
			found = true
		}
	}
	if p.ClientType == "" && c.Request != nil {
		if rc := c.GetHeader("x-client"); rc != "" {
			p.ClientType = rc
		} else if rc := c.Query("client"); rc != "" {
			p.ClientType = rc
		}
	}
	if raw, ok := c.Get("token_issue_type"); ok {
		if it, ok := raw.(int); ok {
			p.IssueType = it
			found = true
		}
	}
	if raw, ok := c.Get("token_client_type"); ok {
		if ct, ok := raw.(string); ok {
			p.TokenClientType = ct
			found = true
		}
	}
	return p, found
}

// WithClientInfo attaches ClientInfo to ctx.
func WithClientInfo(ctx context.Context, info ClientInfo) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, clientInfoContextKey, info)
}

// ClientInfoFromContext retrieves ClientInfo from ctx.
func ClientInfoFromContext(ctx context.Context) (ClientInfo, bool) {
	if ctx == nil {
		return ClientInfo{}, false
	}
	if info, ok := ctx.Value(clientInfoContextKey).(ClientInfo); ok {
		return info, true
	}
	return ClientInfo{}, false
}

// ResolveClientInfo returns the effective (type, name, version) from ctx if present,
// otherwise falling back to the legacy struct fields set by WithClient.
func ResolveClientInfo(ctx context.Context, fallbackType, fallbackName, fallbackVersion string) (string, string, string) {
	if info, ok := ClientInfoFromContext(ctx); ok && !info.IsZero() {
		return info.Type, info.Name, info.Version
	}
	return fallbackType, fallbackName, fallbackVersion
}
