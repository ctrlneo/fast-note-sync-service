package api_router

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/haierkeys/fast-note-sync-service/internal/routers/websocket_router"

	"github.com/gin-gonic/gin"
	"github.com/haierkeys/fast-note-sync-service/internal/app"
	"github.com/haierkeys/fast-note-sync-service/internal/dto"
	"github.com/haierkeys/fast-note-sync-service/internal/middleware"
	"github.com/haierkeys/fast-note-sync-service/internal/service"
	pkgapp "github.com/haierkeys/fast-note-sync-service/pkg/app"
	"github.com/haierkeys/fast-note-sync-service/pkg/code"
	"github.com/haierkeys/fast-note-sync-service/pkg/util"
	"go.uber.org/zap"
)

// ShareHandler share API router handler
// ShareHandler 分享 API 路由处理器
type ShareHandler struct {
	*Handler
}

// NewShareHandler creates ShareHandler instance with WebSocket server
// NewShareHandler 创建带 WebSocket 服务的 ShareHandler 实例
func NewShareHandler(app *app.App, wss *pkgapp.WebsocketServer) *ShareHandler {
	return &ShareHandler{
		Handler: NewHandlerWithWSS(app, wss),
	}
}

// Create creates a share
// @Summary Create resource share
// @Description Create a share token for a specific note or attachment, automatically resolve attachment references and authorize
// @Tags Share
// @Security UserAuthToken
// @Accept json
// @Produce json
// @Param params body dto.ShareCreateRequest true "Share Parameters"
// @Success 200 {object} pkgapp.Res{data=dto.ShareCreateResponse} "Success"
// @Router /api/share [post]
func (h *ShareHandler) Create(c *gin.Context) {
	response := pkgapp.NewResponse(c)
	params := &dto.ShareCreateRequest{}

	// Parameter binding and validation
	// 参数绑定和验证
	valid, errs := pkgapp.BindAndValid(c, params)
	if !valid {
		response.ToResponse(code.ErrorInvalidParams.WithDetails(errs.ErrorsToString()).WithData(errs.MapsToString()))
		return
	}

	uid := pkgapp.GetUID(c)
	ctx := c.Request.Context()

	resType := "file"
	if strings.HasSuffix(strings.ToLower(params.Path), ".md") {
		resType = "note"
	}
	if !h.hasShareResourcePerm(c, resType, true) {
		response.ToResponse(code.ErrorAuthTokenScopeRestricted.WithDetails("Permission denied: " + params.Path))
		return
	}
	if resType == "note" && !h.hasShareResourcePerm(c, "file", false) {
		ctx = service.WithAllowSharedNoteFiles(ctx, false)
	}

	// Call service layer to generate Token (automatically identify type and resolve associated resources)
	// 调用服务层生成 Token (自动识别类型及解析关联资源)
	shareRes, err := h.App.ShareService.ShareGenerate(ctx, uid, params.Vault, params.Path, params.PathHash, params.Password, params.ExpireAt)
	if err != nil {
		if cObj, ok := err.(*code.Code); ok {
			response.ToResponse(cObj)
		} else {
			response.ToResponse(code.Failed.WithDetails(err.Error()))
		}
		return
	}

	shareRes.BaseUrl = h.getShareBaseUrl(c)
	response.ToResponse(code.Success.WithData(shareRes))
	h.WSS.BroadcastToUser(uid, code.Success.WithVault(params.Vault), websocket_router.ShareSyncRefresh)
}

// @Summary Get shared note details
// @Description Get specific note content (restricted read-only access) via share token
// @Tags Share
// @Security ShareAuthToken
// @Param Share-Token header string true "Auth Token"
// @Produce json
// @Param params query dto.ShareResourceRequest true "Get Parameters"
// @Success 200 {object} pkgapp.Res{data=dto.NoteDTO} "Success"
// @Router /api/share/note [get]
func (h *ShareHandler) NoteGet(c *gin.Context) {
	response := pkgapp.NewResponse(c)
	params := &dto.ShareResourceRequest{}

	// Parameter binding and validation
	// 参数绑定和验证
	valid, errs := pkgapp.BindAndValid(c, params)
	if !valid {
		response.ToResponse(code.ErrorInvalidParams.WithDetails(errs.ErrorsToString()).WithData(errs.MapsToString()))
		return
	}

	// Get authorization Token
	// 获取授权 Token
	token, _ := c.Get("share_token")
	shareToken, _ := token.(string)
	if shareToken == "" {
		response.ToResponse(code.ErrorInvalidAuthToken)
		return
	}

	ctx := c.Request.Context()
	noteDTO, err := h.App.ShareService.GetSharedNote(ctx, shareToken, params.ID, params.Password)
	if err != nil {
		if cObj, ok := err.(*code.Code); ok {
			response.ToResponse(cObj)
		} else {
			h.logError(ctx, "ShareHandler.NoteGet", err)
			response.ToResponse(code.Failed.WithDetails(err.Error()))
		}
		return
	}

	response.ToResponse(code.Success.WithData(noteDTO))
}

// GetSharedContent retrieves shared file content
// @Summary Get shared attachment content
// @Description Get raw binary data of a specific attachment via share token
// @Tags Share
// @Security ShareAuthToken
// @Param Share-Token header string true "Auth Token"
// @Produce octet-stream
// @Param params query dto.ShareResourceRequest true "Get Parameters"
// @Success 200 {file} binary "Success"
// @Router /api/share/file [get]
func (h *ShareHandler) FileGet(c *gin.Context) {
	response := pkgapp.NewResponse(c)
	params := &dto.ShareResourceRequest{}

	// Parameter binding and validation
	valid, errs := pkgapp.BindAndValid(c, params)
	if !valid {
		response.ToResponse(code.ErrorInvalidParams.WithDetails(errs.ErrorsToString()).WithData(errs.MapsToString()))
		return
	}

	// Get authorization Token
	token, _ := c.Get("share_token")
	shareToken, _ := token.(string)
	if shareToken == "" {
		response.ToResponse(code.ErrorInvalidAuthToken)
		return
	}

	ctx := c.Request.Context()
	savePath, contentType, mtime, etag, fileName, err := h.App.ShareService.GetSharedFileInfo(ctx, shareToken, params.ID, params.Password)

	if err != nil {
		if cObj, ok := err.(*code.Code); ok {
			response.ToResponse(cObj)
		} else {
			h.logError(ctx, "ShareHandler.FileGet", err)
			response.ToResponse(code.Failed.WithDetails(err.Error()))
		}
		return
	}

	// Open file for zero-copy serving
	file, err := os.Open(savePath)
	if err != nil {
		h.logError(ctx, "ShareHandler.FileGet.Open", err)
		c.AbortWithStatus(http.StatusNotFound)
		return
	}
	defer file.Close()

	// Set response headers and output content
	if contentType != "" {
		c.Header("Content-Type", contentType)
	}
	c.Header("Cache-Control", "private, no-cache, must-revalidate")
	if etag != "" {
		c.Header("ETag", etag)
	}

	http.ServeContent(c.Writer, c.Request, fileName, time.UnixMilli(mtime), file)
}

// Query queries a share by path
// @Summary Query share by path
// @Description Get share token and info by vault and path
// @Tags Share
// @Security UserAuthToken
// @Param params query dto.ShareQueryRequest true "Query Parameters"
// @Success 200 {object} pkgapp.Res{data=dto.ShareCreateResponse} "Success"
// @Router /api/share [get]
func (h *ShareHandler) Query(c *gin.Context) {
	response := pkgapp.NewResponse(c)
	params := &dto.ShareQueryRequest{}

	if valid, errs := pkgapp.BindAndValid(c, params); !valid {
		response.ToResponse(code.ErrorInvalidParams.WithDetails(errs.ErrorsToString()).WithData(errs.MapsToString()))
		return
	}

	uid := pkgapp.GetUID(c)
	ctx := c.Request.Context()

	share, err := h.App.ShareService.GetShareByPath(ctx, uid, params.Vault, params.PathHash)
	if err != nil {
		if cObj, ok := err.(*code.Code); ok {
			response.ToResponse(cObj)
		} else {
			response.ToResponse(code.Failed.WithDetails(err.Error()))
		}
		return
	}

	if !h.hasShareResourcesPerm(c, share.ResType, share.Resources, false) {
		response.ToResponse(code.ErrorAuthTokenScopeRestricted.WithDetails("Permission denied"))
		return
	}

	// Generate Token again (since it's not stored in DB, we use the SID encryption scheme)
	token, err := h.App.TokenManager.ShareGenerate(share.ID, uid, share.Resources)
	if err != nil {
		response.ToResponse(code.Failed.WithDetails(err.Error()))
		return
	}

	// Determine main ID and type for response
	var mainID int64
	var mainType string
	if ids, ok := share.Resources["note"]; ok && len(ids) > 0 {
		mainID, _ = strconv.ParseInt(ids[0], 10, 64)
		mainType = "note"
	} else if ids, ok := share.Resources["file"]; ok && len(ids) > 0 {
		mainID, _ = strconv.ParseInt(ids[0], 10, 64)
		mainType = "file"
	}

	response.ToResponse(code.Success.WithData(&dto.ShareCreateResponse{
		ID:         mainID,
		Type:       mainType,
		Token:      token,
		ExpiresAt:  share.ExpiresAt,
		ShortLink:  share.ShortLink,
		IsPassword: share.Password != "",
		BaseUrl:    h.getShareBaseUrl(c),
	}))
}

// Cancel cancels a share by ID or path
// @Summary Cancel share
// @Description Cancel a share by ID or path parameters
// @Tags Share
// @Security UserAuthToken
// @Accept json
// @Produce json
// @Param params body dto.ShareCancelRequest true "Cancel Parameters"
// @Success 200 {object} pkgapp.Res "Success"
// @Router /api/share [delete]
func (h *ShareHandler) Cancel(c *gin.Context) {
	response := pkgapp.NewResponse(c)
	params := &dto.ShareCancelRequest{}

	if valid, errs := pkgapp.BindAndValid(c, params); !valid {
		response.ToResponse(code.ErrorInvalidParams.WithDetails(errs.ErrorsToString()).WithData(errs.MapsToString()))
		return
	}

	uid := pkgapp.GetUID(c)
	ctx := c.Request.Context()

	scopeStr := h.contextScope(c)
	vaultsStr := h.contextVaults(c)
	broadcastVault := params.Vault

	var err error
	if params.ID > 0 {
		if vaultsStr != "" || scopeStr != "" {
			vaultName, resType, vErr := h.App.ShareService.GetShareResourceMeta(ctx, uid, params.ID)
			if vErr != nil {
				response.ToResponse(code.ErrorAuthTokenScopeRestricted.WithDetails("Permission denied"))
				return
			}
			if vaultsStr != "" && (vaultName == "" || !util.VerifyVaultAccess(vaultsStr, vaultName)) {
				response.ToResponse(code.ErrorAuthTokenScopeRestricted.WithDetails("Vault access restricted"))
				return
			}
			if scopeStr != "" && !h.hasShareResourcePerm(c, resType, true) {
				response.ToResponse(code.ErrorAuthTokenScopeRestricted.WithDetails("Permission denied"))
				return
			}
			if vaultName != "" {
				broadcastVault = vaultName
			}
		}
		err = h.App.ShareService.StopShare(ctx, uid, params.ID)
	} else if params.Vault != "" && params.PathHash != "" {
		if scopeStr != "" {
			share, sErr := h.App.ShareService.GetShareByPath(ctx, uid, params.Vault, params.PathHash)
			if sErr != nil {
				if cObj, ok := sErr.(*code.Code); ok {
					response.ToResponse(cObj)
				} else {
					response.ToResponse(code.Failed.WithDetails(sErr.Error()))
				}
				return
			}
			if !h.hasShareResourcePerm(c, share.ResType, true) {
				response.ToResponse(code.ErrorAuthTokenScopeRestricted.WithDetails("Permission denied"))
				return
			}
		}
		err = h.App.ShareService.StopShareByPath(ctx, uid, params.Vault, params.PathHash)
	} else {
		response.ToResponse(code.ErrorInvalidParams.WithDetails("Either ID or Vault + PathHash must be provided"))
		return
	}

	if err != nil {
		if cObj, ok := err.(*code.Code); ok {
			response.ToResponse(cObj)
		} else {
			response.ToResponse(code.Failed.WithDetails(err.Error()))
		}
		return
	}

	response.ToResponse(code.Success)
	h.WSS.BroadcastToUser(uid, code.Success.WithVault(broadcastVault), websocket_router.ShareSyncRefresh)
}

// UpdatePassword updates share password and expiration time
// @Summary Update share password
// @Description Set or update password and expiration time for a share record
// @Tags Share
// @Security UserAuthToken
// @Accept json
// @Produce json
// @Param params body dto.SharePasswordUpdateRequest true "Update Parameters"
// @Success 200 {object} pkgapp.Res "Success"
// @Router /api/share/password [post]
func (h *ShareHandler) UpdatePassword(c *gin.Context) {
	response := pkgapp.NewResponse(c)
	params := &dto.SharePasswordUpdateRequest{}

	if valid, errs := pkgapp.BindAndValid(c, params); !valid {
		response.ToResponse(code.ErrorInvalidParams.WithDetails(errs.ErrorsToString()).WithData(errs.MapsToString()))
		return
	}

	uid := pkgapp.GetUID(c)
	ctx := c.Request.Context()

	if h.contextScope(c) != "" {
		share, sErr := h.App.ShareService.GetShareByPath(ctx, uid, params.Vault, params.PathHash)
		if sErr != nil {
			if cObj, ok := sErr.(*code.Code); ok {
				response.ToResponse(cObj)
			} else {
				response.ToResponse(code.Failed.WithDetails(sErr.Error()))
			}
			return
		}
		if !h.hasShareResourcePerm(c, share.ResType, true) {
			response.ToResponse(code.ErrorAuthTokenScopeRestricted.WithDetails("Permission denied"))
			return
		}
	}

	err := h.App.ShareService.UpdateSharePassword(ctx, uid, params.Vault, params.Path, params.PathHash, params.Password, params.ExpireAt)
	if err != nil {
		if cObj, ok := err.(*code.Code); ok {
			response.ToResponse(cObj)
		} else {
			response.ToResponse(code.Failed.WithDetails(err.Error()))
		}
		return
	}

	response.ToResponse(code.Success)
}

// CreateShortLink creates a short link for an existing share
// @Summary Create short link for share
// @Description Call sink.cool API to generate a short link for a given share record
// @Tags Share
// @Security UserAuthToken
// @Accept json
// @Produce json
// @Param params body dto.ShareShortLinkCreateRequest true "Short Link Parameters"
// @Success 200 {object} pkgapp.Res{data=string} "Success"
// @Router /api/share/short_link [post]
func (h *ShareHandler) CreateShortLink(c *gin.Context) {
	response := pkgapp.NewResponse(c)
	params := &dto.ShareShortLinkCreateRequest{}

	if valid, errs := pkgapp.BindAndValid(c, params); !valid {
		response.ToResponse(code.ErrorInvalidParams.WithDetails(errs.ErrorsToString()).WithData(errs.MapsToString()))
		return
	}

	uid := pkgapp.GetUID(c)
	ctx := c.Request.Context()

	if h.contextScope(c) != "" {
		share, sErr := h.App.ShareService.GetShareByPath(ctx, uid, params.Vault, params.PathHash)
		if sErr != nil {
			if cObj, ok := sErr.(*code.Code); ok {
				response.ToResponse(cObj)
			} else {
				response.ToResponse(code.Failed.WithDetails(sErr.Error()))
			}
			return
		}
		if !h.hasShareResourcePerm(c, share.ResType, true) || !h.hasShareResourcesPerm(c, share.ResType, share.Resources, false) {
			response.ToResponse(code.ErrorAuthTokenScopeRestricted.WithDetails("Permission denied"))
			return
		}
	}

	// Only compute baseURL when client did not provide the full share URL
	baseURL := ""
	if params.URL == "" {
		baseURL = fmt.Sprintf("%s://%s", c.Request.URL.Scheme, c.Request.Host)
	}

	shortURL, err := h.App.ShareService.CreateShortLink(ctx, uid, params.Vault, params.Path, params.PathHash, baseURL, params.URL, params.IsForce)
	if err != nil {
		if cObj, ok := err.(*code.Code); ok {
			response.ToResponse(cObj)
		} else {
			response.ToResponse(code.Failed.WithDetails(err.Error()))
		}
		return
	}

	response.ToResponse(code.Success.WithData(shortURL))
}

// List lists all shares of a user
// @Summary List shares
// @Description Get all active and inactive shares of the user, supports sorting and pagination
// @Tags Share
// @Security UserAuthToken
// @Param sort_by query string false "Sort field: created_at, updated_at, expires_at (default: created_at)"
// @Param sort_order query string false "Sort direction: asc or desc (default: desc)"
// @Param page query int false "Page number"
// @Param pageSize query int false "Page size"
// @Produce json
// @Success 200 {object} pkgapp.Res{data=pkgapp.ListRes{list=[]dto.ShareListItem}} "Success"
// @Router /api/shares [get]
func (h *ShareHandler) List(c *gin.Context) {
	response := pkgapp.NewResponse(c)
	params := &dto.ShareListRequest{}

	if valid, errs := pkgapp.BindAndValid(c, params); !valid {
		response.ToResponse(code.ErrorInvalidParams.WithDetails(errs.ErrorsToString()).WithData(errs.MapsToString()))
		return
	}

	uid := pkgapp.GetUID(c)
	ctx := c.Request.Context()
	pager := pkgapp.NewPager(c)

	items, count, err := h.App.ShareService.ListShares(ctx, uid, params.SortBy, params.SortOrder, pager)
	if err != nil {
		response.ToResponse(code.Failed.WithDetails(err.Error()))
		return
	}

	baseUrl := h.getShareBaseUrl(c)
	vaultsStr := h.contextVaults(c)
	scopeStr := h.contextScope(c)
	if vaultsStr != "" || scopeStr != "" {
		filtered := make([]*dto.ShareListItem, 0, len(items))
		for _, item := range items {
			if vaultsStr != "" && (item.VaultName == "" || !util.VerifyVaultAccess(vaultsStr, item.VaultName)) {
				continue
			}
			if scopeStr != "" {
				resType := item.ResType
				if resType == "" {
					if len(item.Resources["note"]) > 0 {
						resType = "note"
					} else if len(item.Resources["file"]) > 0 {
						resType = "file"
					}
				}
				if !h.hasShareResourcesPerm(c, resType, item.Resources, false) {
					continue
				}
			}
			item.BaseUrl = baseUrl
			filtered = append(filtered, item)
		}
		response.ToResponseList(code.Success, filtered, len(filtered))
		return
	}

	for i := range items {
		items[i].BaseUrl = baseUrl
	}

	response.ToResponseList(code.Success, items, count)
}

// NoteSharePaths returns active shared note paths for a vault
// NoteSharePaths 返回指定 vault 下有效分享的笔记路径列表，供前端懒加载分享图标
// @Summary Get active shared note paths
// @Tags Share
// @Security UserAuthToken
// @Param vault query string true "Vault name"
// @Success 200 {object} pkgapp.Res{data=[]string} "Success"
// @Router /api/notes/share-paths [get]
func (h *ShareHandler) NoteSharePaths(c *gin.Context) {
	response := pkgapp.NewResponse(c)
	vault := c.Query("vault")
	if vault == "" {
		response.ToResponse(code.ErrorInvalidParams)
		return
	}

	uid := pkgapp.GetUID(c)
	ctx := c.Request.Context()

	paths, err := h.App.ShareService.GetActiveNotePathsByVault(ctx, uid, vault)
	if err != nil {
		if cObj, ok := err.(*code.Code); ok {
			response.ToResponse(cObj)
		} else {
			response.ToResponse(code.Failed.WithDetails(err.Error()))
		}
		return
	}

	response.ToResponse(code.Success.WithData(paths))
}

// logError records error log, including Trace ID
// logError 记录错误日志，包含 Trace ID
func (h *ShareHandler) logError(ctx context.Context, method string, err error) {
	traceID := middleware.GetTraceID(ctx)
	h.App.Logger().Error(method,
		zap.Error(err),
		zap.String("traceId", traceID),
	)
}
func (h *ShareHandler) contextScope(c *gin.Context) string {
	if s, ok := c.Get("scope"); ok {
		if str, ok := s.(string); ok {
			return str
		}
	}
	return ""
}

func (h *ShareHandler) contextVaults(c *gin.Context) string {
	if v, ok := c.Get("vaults"); ok {
		if str, ok := v.(string); ok {
			return str
		}
	}
	return ""
}

func (h *ShareHandler) hasShareResourcePerm(c *gin.Context, resType string, isWrite bool) bool {
	scopeStr := h.contextScope(c)
	if scopeStr == "" {
		return true
	}
	var fn string
	switch resType {
	case "note":
		if isWrite {
			fn = "note_w"
		} else {
			fn = "note_r"
		}
	case "file":
		if isWrite {
			fn = "file_w"
		} else {
			fn = "file_r"
		}
	default:
		return false
	}
	reqClient := ""
	if rc, ok := c.Get("req_client_type"); ok {
		reqClient, _ = rc.(string)
	}
	if reqClient == "" {
		reqClient = c.GetHeader("x-client")
	}
	if reqClient == "" {
		reqClient = c.Query("client")
	}
	return pkgapp.VerifyPermissions(scopeStr, "rest", reqClient, fn)
}

// hasShareResourcesPerm verifies permission for both primaryType and every resource type
// actually included in the share's authorized resources map (e.g. mixed note+file shares).
func (h *ShareHandler) hasShareResourcesPerm(c *gin.Context, primaryType string, resources map[string][]string, isWrite bool) bool {
	if h.contextScope(c) == "" {
		return true
	}
	checkedAny := false
	if primaryType != "" {
		checkedAny = true
		if !h.hasShareResourcePerm(c, primaryType, isWrite) {
			return false
		}
	}
	for resType, ids := range resources {
		if len(ids) == 0 {
			continue
		}
		checkedAny = true
		if !h.hasShareResourcePerm(c, resType, isWrite) {
			return false
		}
	}
	return checkedAny
}

func (h *ShareHandler) getShareBaseUrl(c *gin.Context) string {
	cfg := h.App.Config().Server
	if cfg.WebGuiPort != "" && cfg.SharePort != "" {
		if cfg.ShareBaseUrl != "" {
			return cfg.ShareBaseUrl
		}
	}

	// Priority 1: ExtApiUrl
	if cfg.ExtApiUrl != "" {
		return cfg.ExtApiUrl
	}

	// Priority 2: Dynamic construction
	scheme := "http"
	if c.Request.TLS != nil || c.GetHeader("X-Forwarded-Proto") == "https" {
		scheme = "https"
	}

	return fmt.Sprintf("%s://%s", scheme, c.Request.Host)
}
