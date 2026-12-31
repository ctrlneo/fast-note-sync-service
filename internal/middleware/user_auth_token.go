package middleware

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/haierkeys/fast-note-sync-service/internal/domain"
	"github.com/haierkeys/fast-note-sync-service/internal/service"
	"github.com/haierkeys/fast-note-sync-service/pkg/app"
	"github.com/haierkeys/fast-note-sync-service/pkg/code"

	"github.com/gin-gonic/gin"
)

func UserAuthTokenWithConfig(secretKey string, tokenService service.TokenService) gin.HandlerFunc {
	return func(c *gin.Context) {
		response := app.NewResponse(c)
		user, scope, vaults, dbToken, appErr := AuthenticateUserToken(c, secretKey, tokenService)
		if appErr != nil {
			response.ToResponse(appErr)
			c.Abort()
			return
		}
		reqClientType := resolveRequestClientType(c, dbToken)
		principal := app.Principal{
			UID:             user.UID,
			TokenID:         user.TokenID,
			Scope:           scope,
			Vaults:          vaults,
			ClientType:      reqClientType,
			IssueType:       dbToken.IssueType,
			TokenClientType: dbToken.ClientType,
		}
		app.SetPrincipal(c, principal)

		clientName := c.GetHeader("X-Client-Name")
		if clientName != "" {
			if decoded, err := url.QueryUnescape(clientName); err == nil {
				clientName = decoded
			}
		}
		c.Request = c.Request.WithContext(app.WithClientInfo(c.Request.Context(), app.ClientInfo{
			Type:    c.GetHeader("X-Client"),
			Name:    clientName,
			Version: c.GetHeader("X-Client-Version"),
		}))

		// Keep legacy Gin keys populated for backward compatibility with existing handlers/tests.
		c.Set("user_token", user)
		c.Set("scope", scope)
		c.Set("vaults", vaults)
		c.Set("token_issue_type", dbToken.IssueType)
		c.Set("token_client_type", dbToken.ClientType)
		c.Set("req_client_type", reqClientType)
		c.Next()
	}
}

func ExtractUserAuthToken(c *gin.Context) string {
	authHeader := c.GetHeader("Authorization")
	if authHeader != "" && strings.HasPrefix(authHeader, "Bearer ") {
		return strings.TrimPrefix(authHeader, "Bearer ")
	}

	if authHeader := c.GetHeader("Token"); authHeader != "" {
		return authHeader
	}
	if authHeader := c.GetHeader("token"); authHeader != "" {
		return authHeader
	}

	return c.Query("token")
}

func AuthenticateUserToken(c *gin.Context, secretKey string, tokenService service.TokenService) (*app.UserEntity, string, string, *domain.AuthToken, *code.Code) {
	token := ExtractUserAuthToken(c)
	if token == "" {
		return nil, "", "", nil, code.ErrorNotUserAuthToken
	}

	user, err := app.ParseTokenWithKey(token, secretKey)
	if err != nil {
		if appErr, ok := err.(*code.Code); ok {
			return nil, "", "", nil, appErr
		}
		return nil, "", "", nil, code.ErrorInvalidUserAuthToken
	}

	ctx := c.Request.Context()
	dbToken, err := tokenService.GetActiveToken(ctx, user.UID, user.TokenID)
	if err != nil || dbToken == nil {
		if appErr, ok := err.(*code.Code); ok {
			return nil, "", "", nil, appErr
		}
		return nil, "", "", nil, code.ErrorInvalidUserAuthToken
	}

	if dbToken.TokenString != "" && user.Nonce != dbToken.TokenString {
		return nil, "", "", nil, code.ErrorInvalidUserAuthToken.WithDetails("Token has been rotated")
	}

	reqClientType := resolveRequestClientType(c, dbToken)

	if dbToken.IssueType == 1 && !app.MatchWildcard(dbToken.ClientType, reqClientType) {
		return nil, "", "", nil, code.ErrorAuthTokenClientRestricted.WithDetails("Client mismatch")
	}

	if dbToken.UserAgent != "" {
		if reqUserAgent := c.GetHeader("User-Agent"); !app.MatchWildcard(dbToken.UserAgent, reqUserAgent) {
			return nil, "", "", nil, code.ErrorAuthTokenUARestricted.WithDetails("User-Agent mismatch")
		}
	}

	if dbToken.BoundIP != "" {
		if reqIP := c.ClientIP(); !app.MatchWildcard(dbToken.BoundIP, reqIP) {
			return nil, "", "", nil, code.ErrorAuthTokenIPRestricted.WithDetails("IP mismatch")
		}
	}

	path := c.Request.URL.Path
	method := c.Request.Method
	isRead := method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
	var function string

	isShareEndpoint := strings.HasPrefix(path, "/api/share")
	var resource string
	switch {
	case (path == "/api/vault" && isRead) || strings.HasPrefix(path, "/api/note") || strings.HasPrefix(path, "/api/folder"):
		resource = "note"
	case strings.HasPrefix(path, "/api/file") || strings.HasPrefix(path, "/api/storage"):
		resource = "file"
	case strings.HasPrefix(path, "/api/setting") || strings.HasPrefix(path, "/api/admin") || strings.HasPrefix(path, "/api/vault") || strings.HasPrefix(path, "/api/backup") || strings.HasPrefix(path, "/api/git-sync") || strings.HasPrefix(path, "/api/token") || strings.HasPrefix(path, "/api/sync-logs"):
		resource = "config"
	}

	if resource != "" {
		if isRead {
			function = resource + "_r"
		} else {
			function = resource + "_w"
		}
	}

	protocol := "rest"
	if strings.HasPrefix(path, "/api/mcp") {
		protocol = "mcp"
	}

	principal := app.Principal{
		UID:             user.UID,
		TokenID:         user.TokenID,
		Scope:           dbToken.Scope,
		Vaults:          dbToken.Vaults,
		ClientType:      reqClientType,
		IssueType:       dbToken.IssueType,
		TokenClientType: dbToken.ClientType,
	}

	if path != "/api/health" {
		var permitted bool
		if isShareEndpoint {
			// Share endpoints operate on either notes or files; require at least one matching
			// resource permission here, then enforce exact note vs file RBAC inside ShareHandler.
			if isRead {
				permitted = principal.CanAny(protocol, "note_r", "file_r")
			} else {
				permitted = principal.CanAny(protocol, "note_w", "file_w")
			}
		} else {
			permitted = principal.Can(protocol, function)
		}
		if !permitted {
			resPath := c.Query("path")
			if resPath == "" {
				resPath = c.Query("name")
			}
			if resPath == "" {
				resPath = c.Query("file")
			}
			if resPath == "" {
				resPath = path
			}
			return nil, "", "", nil, code.ErrorAuthTokenScopeRestricted.WithDetails("Permission denied: " + resPath)
		}
	}

	if principal.HasVaultRestriction() {
		// Validate EVERY vault value across query, form, and JSON body to prevent parameter pollution.
		// Fail closed immediately if the request body exceeds configured size limits.
		vaultValues, paramErr := app.RequestParamValuesChecked(c, "vault")
		if paramErr != nil {
			return nil, "", "", nil, code.ErrorInvalidParams.WithDetails("Request body too large")
		}
		for _, targetVault := range vaultValues {
			if !principal.CanAccessVault(targetVault) {
				return nil, "", "", nil, code.ErrorAuthTokenScopeRestricted.WithDetails("Vault access restricted: " + targetVault)
			}
		}
	}

	// Snapshot request fields synchronously before launching goroutine to avoid gin.Context reuse data races
	// 在启动异步协程前同步拷贝请求字段快照，避免 Gin 复用 gin.Context 导致的数据竞争
	rawClientName := c.GetHeader("x-client-name")
	clientVersion := c.GetHeader("x-client-version")
	clientIP := c.ClientIP()
	userAgent := c.GetHeader("User-Agent")
	statusCode := int64(c.Writer.Status())
	tokenID := dbToken.ID
	tokenUID := dbToken.UID

	go func() {
		clientName := rawClientName
		if clientName != "" {
			if decoded, err := url.QueryUnescape(clientName); err == nil {
				clientName = decoded
			}
		}

		log := &domain.AuthTokenLog{
			TokenID:       tokenID,
			UID:           tokenUID,
			Protocol:      protocol,
			Client:        reqClientType,
			ClientName:    clientName,
			ClientVersion: clientVersion,
			IP:            clientIP,
			UA:            userAgent,
			StatusCode:    statusCode,
		}
		_ = tokenService.RecordAccessLog(context.Background(), log)
	}()

	return user, dbToken.Scope, dbToken.Vaults, dbToken, nil
}

func resolveRequestClientType(c *gin.Context, dbToken *domain.AuthToken) string {
	reqClientType := c.GetHeader("x-client")
	if reqClientType == "" {
		reqClientType = c.Query("client")
	}
	if reqClientType == "" && dbToken != nil && dbToken.IssueType == 1 && isHeaderlessLoginTokenResourceRead(c) {
		reqClientType = dbToken.ClientType
	}
	return reqClientType
}

func isHeaderlessLoginTokenResourceRead(c *gin.Context) bool {
	return c.Request.URL.Path == "/api/file" &&
		(c.Request.Method == http.MethodGet || c.Request.Method == http.MethodHead)
}

// UserAuthToken user Token authentication middleware (no secret key, always fails)
// UserAuthToken 用户 Token 认证中间件（无密钥，始终失败）
// Deprecated: Use UserAuthTokenWithConfig instead
// Deprecated: 推荐使用 UserAuthTokenWithConfig
func UserAuthToken() gin.HandlerFunc {
	// Without token service this cannot work properly in 3D RBAC
	return UserAuthTokenWithConfig("", nil)
}
