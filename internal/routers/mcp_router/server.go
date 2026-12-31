package mcp_router

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/haierkeys/fast-note-sync-service/internal/app"
	pkgapp "github.com/haierkeys/fast-note-sync-service/pkg/app"
	"github.com/haierkeys/fast-note-sync-service/pkg/code"
	"github.com/mark3labs/mcp-go/mcp"
	mcpsrv "github.com/mark3labs/mcp-go/server"
	"go.uber.org/zap"
)

func getUIDFromContext(ctx context.Context) int64 {
	if p, ok := pkgapp.PrincipalFromContext(ctx); ok && p.UID > 0 {
		return p.UID
	}
	return 0
}

func getClientInfoFromContext(ctx context.Context) (string, string, string) {
	if info, ok := pkgapp.ClientInfoFromContext(ctx); ok && !info.IsZero() {
		return info.Type, info.Name, info.Version
	}
	var cType, cName, cVer string
	if val := ctx.Value("client_type"); val != nil {
		cType, _ = val.(string)
	}
	if val := ctx.Value("client_name"); val != nil {
		cName, _ = val.(string)
	}
	if val := ctx.Value("client_version"); val != nil {
		cVer, _ = val.(string)
	}
	return cType, cName, cVer
}

func getDefaultVaultName(ctx context.Context, appContainer *app.App) string {
	// 1. From context (Header X-Default-Vault-Name)
	if val := ctx.Value("default_vault_name"); val != nil {
		if name, ok := val.(string); ok && name != "" {
			return name
		}
	}

	uid := getUIDFromContext(ctx)

	// 2. From user settings (placeholder, assuming there might be a default vault setting)
	// We can try to list vaults and pick the first one as a fallback for now
	vaults, err := appContainer.VaultService.List(ctx, uid)
	if err == nil && len(vaults) > 0 {
		return vaults[0].Name
	}

	return "Default"
}

func getArgs(req mcp.CallToolRequest) map[string]interface{} {
	if req.Params.Arguments != nil {
		if args, ok := req.Params.Arguments.(map[string]interface{}); ok {
			return args
		}
	}
	return make(map[string]interface{})
}

func checkPermission(ctx context.Context, function string) error {
	p, ok := pkgapp.PrincipalFromContext(ctx)
	if !ok || !p.IsAuthenticated() {
		return fmt.Errorf("unauthorized: missing authenticated user")
	}
	if p.ClientType == "" {
		p.ClientType, _, _ = getClientInfoFromContext(ctx)
	}
	if !p.Can("mcp", function) {
		return fmt.Errorf("permission denied: %s", function)
	}
	return nil
}

// checkVaultAccess verifies whether the target vault is permitted by the token's vault allowlist.
// If the token has no vault restriction (vaults == ""), all vaults are allowed.
func checkVaultAccess(ctx context.Context, vault string) error {
	p, _ := pkgapp.PrincipalFromContext(ctx)
	if !p.CanAccessVault(vault) {
		return fmt.Errorf("vault access restricted: %s", vault)
	}
	return nil
}

// mcpToolError renders a service/repository error for MCP clients.
// Structured *code.Code errors preserve their machine-readable JSON payload
// (redacting details for internal infrastructure error codes in release mode).
// Non-code internal errors are logged server-side and redacted in release mode.
func mcpToolError(appContainer *app.App, tool string, err error) *mcp.CallToolResult {
	var codeErr *code.Code
	if errors.As(err, &codeErr) {
		payload := map[string]interface{}{
			"code":    codeErr.Code(),
			"status":  false,
			"message": codeErr.Msg(),
		}
		if codeErr.HaveData() {
			payload["data"] = codeErr.Data()
		}
		if codeErr.HaveDetails() && !(gin.Mode() == gin.ReleaseMode && codeErr.IsInternalError()) {
			payload["details"] = strings.Join(codeErr.Details(), ",")
		}
		if b, mErr := json.Marshal(payload); mErr == nil {
			return mcp.NewToolResultError(string(b))
		}
		return mcp.NewToolResultError(codeErr.Msg())
	}
	if appContainer != nil && appContainer.Logger() != nil && err != nil {
		appContainer.Logger().Error("mcp tool error", zap.String("tool", tool), zap.Error(err))
	}
	if gin.Mode() == gin.ReleaseMode || err == nil {
		return mcp.NewToolResultError("internal server error")
	}
	return mcp.NewToolResultError(err.Error())
}

func NewMCPServer(appContainer *app.App, wss *pkgapp.WebsocketServer) *mcpsrv.MCPServer {
	// Create MCP server
	srv := mcpsrv.NewMCPServer(
		"fast-note-sync-service",
		appContainer.Version().Version,
	)

	// Note Tools
	registerNoteTools(srv, appContainer, wss)

	// File Tools
	registerFileTools(srv, appContainer, wss)

	// Folder Tools
	registerFolderTools(srv, appContainer, wss)

	// Vault Tools
	registerVaultTools(srv, appContainer)

	// Knowledge-query tools: search, link-graph integrity, tags, recency,
	// folder listing and vault statistics.
	registerSearchTools(srv, appContainer)

	return srv
}
