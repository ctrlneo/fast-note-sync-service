package api_router

import (
	"github.com/gin-gonic/gin"
	"github.com/haierkeys/fast-note-sync-service/internal/app"
	"github.com/haierkeys/fast-note-sync-service/internal/dto"
	"github.com/haierkeys/fast-note-sync-service/internal/service"
	pkgapp "github.com/haierkeys/fast-note-sync-service/pkg/app"
	"github.com/haierkeys/fast-note-sync-service/pkg/code"
)

// AdminControlHandler Admin control configuration API router handler
// AdminControlHandler 管理控制配置 API 路由处理器
// Uses App Container to inject dependencies
// 使用 App Container 注入依赖
type AdminControlHandler struct {
	*Handler
	wss *pkgapp.WebsocketServer
}

// NewAdminControlHandler creates AdminControlHandler instance
// NewAdminControlHandler 创建 AdminControlHandler 实例
func NewAdminControlHandler(a *app.App, wss *pkgapp.WebsocketServer) *AdminControlHandler {
	return &AdminControlHandler{
		Handler: NewHandler(a),
		wss:     wss,
	}
}

func (h *AdminControlHandler) adminService() service.AdminService {
	if h.App != nil && h.App.AdminService != nil {
		return h.App.AdminService
	}
	return service.NewAdminService(h.App.Logger())
}

// requireAdmin validates that the caller is authenticated and matches the configured AdminUID.
// AdminUID <= 0 fails closed and denies every user.
func (h *AdminControlHandler) requireAdmin(c *gin.Context, response *pkgapp.Response) (int64, bool) {
	uid := pkgapp.GetUID(c)
	if uid == 0 {
		response.ToResponse(code.ErrorInvalidUserAuthToken)
		return 0, false
	}
	cfg := h.App.Config()
	if cfg.User.AdminUID <= 0 || uid != int64(cfg.User.AdminUID) {
		response.ToResponse(code.ErrorUserIsNotAdmin)
		return 0, false
	}
	return uid, true
}

// Config retrieves WebGUI configuration (public interface)
// @Summary Get WebGUI basic config
// @Description Get non-sensitive configuration required for frontend display, such as font settings, registration status, etc.
// @Tags Config
// @Produce json
// @Success 200 {object} pkgapp.Res{data=dto.AdminWebGUIConfig} "Success"
// @Router /api/webgui/config [get]
func (h *AdminControlHandler) Config(c *gin.Context) {
	response := pkgapp.NewResponse(c)
	cfg := h.App.Config()
	ftsBleveEnabled := true
	if cfg.App.FtsBleveEnabled != nil {
		ftsBleveEnabled = *cfg.App.FtsBleveEnabled
	}
	data := dto.AdminWebGUIConfig{
		PasswordLoginIsEnable: cfg.User.PasswordLoginEnabled(),
		FontSet:               cfg.WebGUI.FontSet,
		RegisterIsEnable:      h.App.UserService.IsRegisterEnabled(c),
		FtsBleveEnabled:       ftsBleveEnabled,
	}
	response.ToResponse(code.Success.WithData(data))
}

// CheckAdmin checks if current user has admin privileges
// @Summary Check admin permission
// @Description Check if the current logged-in user has system admin privileges
// @Tags Config
// @Security UserAuthToken
// @Produce json
// @Success 200 {object} pkgapp.Res{data=dto.AdminCheckResponse} "Success"
// @Router /api/admin/check [get]
func (h *AdminControlHandler) CheckAdmin(c *gin.Context) {
	response := pkgapp.NewResponse(c)
	cfg := h.App.Config()
	uid := pkgapp.GetUID(c)

	isAdmin := false
	if uid != 0 && cfg.User.AdminUID > 0 && uid == int64(cfg.User.AdminUID) {
		isAdmin = true
	}

	response.ToResponse(code.Success.WithData(dto.AdminCheckResponse{
		IsAdmin: isAdmin,
	}))
}
