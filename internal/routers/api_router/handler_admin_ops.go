package api_router

import (
	"os"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/haierkeys/fast-note-sync-service/internal/dto"
	pkgapp "github.com/haierkeys/fast-note-sync-service/pkg/app"
	"github.com/haierkeys/fast-note-sync-service/pkg/code"
	"go.uber.org/zap"
	"golang.org/x/mod/semver"
)

// GetSystemInfo retrieves system monitoring information (requires admin privileges)
// @Summary Get system stats
// @Description Get server runtime, CPU, memory, host and process info, requires admin privileges
// @Tags System
// @Produce json
// @Security UserAuthToken
// @Success 200 {object} pkgapp.Res{data=dto.AdminSystemInfo} "Success"
// @Router /api/admin/system/info [get]
func (h *AdminControlHandler) GetSystemInfo(c *gin.Context) {
	response := pkgapp.NewResponse(c)
	if _, ok := h.requireAdmin(c, response); !ok {
		return
	}

	data := h.adminService().CollectSystemInfo(h.App.StartTime)
	response.ToResponse(code.Success.WithData(data))
}

// Upgrade triggers server automatic upgrade
// @Summary Trigger server upgrade
// @Description Download latest version and restart server
// @Tags System
// @Produce json
// @Security UserAuthToken
// @Param version query string true "Version to upgrade (e.g. 2.0.10 or latest)"
// @Success 200 {object} pkgapp.Res "Success"
// @Router /api/admin/upgrade [get]
func (h *AdminControlHandler) Upgrade(c *gin.Context) {
	response := pkgapp.NewResponse(c)
	if _, ok := h.requireAdmin(c, response); !ok {
		return
	}
	cfg := h.App.Config()

	var upgradeReq dto.UpgradeRequest
	if ok, validErrs := pkgapp.BindAndValid(c, &upgradeReq); !ok {
		response.ToResponse(code.ErrorInvalidParams.WithDetails(validErrs.Errors()...))
		return
	}

	if upgradeReq.Version != "latest" {
		v := upgradeReq.Version
		if !strings.HasPrefix(v, "v") {
			v = "v" + v
		}
		if !semver.IsValid(v) {
			h.App.Logger().Warn("apiRouter.AdminControl.Upgrade invalid version format", zap.String("version", upgradeReq.Version))
			response.ToResponse(code.ErrorInvalidParams.WithDetails("invalid version format"))
			return
		}
	}

	checkInfo := h.App.CheckVersion("")
	version := upgradeReq.Version
	if upgradeReq.Version == "latest" {
		if !checkInfo.VersionIsNew {
			response.ToResponse(code.Success.WithDetails("Current version is already up to date"))
			return
		}
		version = checkInfo.VersionNewName
	}

	versionRaw := strings.TrimPrefix(version, "v")

	useGitHub := checkInfo.GithubAvailable
	if cfg.App.PullSource == "auto" {
		snap := h.App.SourceSelector().Probe(c.Request.Context())
		useGitHub = snap.UseGitHub
	}

	extractedBinaryPath, err := h.adminService().PrepareUpgradeBinary(c.Request.Context(), cfg.App.TempPath, versionRaw, useGitHub)
	if err != nil {
		response.ToResponse(code.Failed.WithDetails(err.Error()))
		return
	}

	h.App.TriggerUpgrade(extractedBinaryPath)
	response.ToResponse(code.Success.WithDetails("Upgrade triggered, server is restarting..."))
}

// Restart triggers server automatic restart
// @Summary Trigger server restart
// @Description Gracefully restart the server
// @Tags System
// @Produce json
// @Security UserAuthToken
// @Success 200 {object} pkgapp.Res "Success"
// @Router /api/admin/restart [get]
func (h *AdminControlHandler) Restart(c *gin.Context) {
	response := pkgapp.NewResponse(c)
	if _, ok := h.requireAdmin(c, response); !ok {
		return
	}

	currentBinary, err := os.Executable()
	if err != nil {
		response.ToResponse(code.Failed.WithDetails("Failed to get current executable path: " + err.Error()))
		return
	}

	h.App.TriggerUpgrade(currentBinary)
	response.ToResponse(code.Success.WithDetails("Restart triggered, server is restarting..."))
}

// GC triggers manual garbage collection and releases memory to OS (requires admin privileges)
// GC 手动触发垃圾回收并释放内存给操作系统（需要管理员权限）
// @Summary Trigger manual GC
// @Description Manually run Go runtime GC and release memory to OS, requires admin privileges
// @Tags System
// @Produce json
// @Security UserAuthToken
// @Success 200 {object} pkgapp.Res "Success"
// @Failure 403 {object} pkgapp.Res "Insufficient privileges"
// @Router /api/admin/gc [get]
func (h *AdminControlHandler) GC(c *gin.Context) {
	response := pkgapp.NewResponse(c)
	if _, ok := h.requireAdmin(c, response); !ok {
		return
	}

	res := h.adminService().RunManualGC()
	data := gin.H{
		"duration":    res.Duration.String(),
		"allocBefore": res.AllocBefore,
		"allocAfter":  res.AllocAfter,
		"released":    res.Released,
	}

	response.ToResponse(code.Success.WithData(data).WithDetails("Manual GC completed successfully"))
}

// GetWSClients retrieves all currently connected WebSocket clients (requires admin privileges)
// @Summary Get connected WebSocket clients
// @Description Get a list of all current WebSocket connections, requires admin privileges
// @Tags System
// @Security UserAuthToken
// @Produce json
// @Success 200 {object} pkgapp.Res{data=[]pkgapp.WSClientInfo} "Success"
// @Failure 403 {object} pkgapp.Res "Insufficient privileges"
// @Router /api/admin/ws_clients [get]
func (h *AdminControlHandler) GetWSClients(c *gin.Context) {
	response := pkgapp.NewResponse(c)
	if _, ok := h.requireAdmin(c, response); !ok {
		return
	}

	clients := h.wss.GetClients()
	response.ToResponse(code.Success.WithData(clients))
}

// KickWSClient kicks a WebSocket client (requires admin privileges)
// @Summary Kick a WebSocket client
// @Description Kick a WebSocket client by TraceID, requires admin privileges
// @Tags System
// @Security UserAuthToken
// @Param traceId path string true "Trace ID of the client"
// @Produce json
// @Success 200 {object} pkgapp.Res "Success"
// @Failure 403 {object} pkgapp.Res "Insufficient privileges"
// @Router /api/admin/ws_client/{traceId} [delete]
func (h *AdminControlHandler) KickWSClient(c *gin.Context) {
	response := pkgapp.NewResponse(c)
	if _, ok := h.requireAdmin(c, response); !ok {
		return
	}

	traceID := c.Param("traceId")
	if traceID == "" {
		response.ToResponse(code.ErrorInvalidParams.WithDetails("traceId is required"))
		return
	}

	if ok := h.wss.KickClient(traceID); !ok {
		response.ToResponse(code.Failed.WithDetails("Client not found or already disconnected"))
		return
	}

	response.ToResponse(code.Success.WithDetails("Client kicked successfully"))
}

// CloudflaredTunnelDownload triggers cloudflared binary download (requires admin privileges)
// @Summary Download cloudflared binary
// @Description Trigger the download of cloudflared binary for the current platform
// @Tags System
// @Security UserAuthToken
// @Produce json
// @Success 200 {object} pkgapp.Res "Success"
// @Router /api/admin/cloudflared_tunnel_download [get]
func (h *AdminControlHandler) CloudflaredTunnelDownload(c *gin.Context) {
	response := pkgapp.NewResponse(c)
	if _, ok := h.requireAdmin(c, response); !ok {
		return
	}

	h.App.Logger().Info("Starting manual cloudflared binary download via API")

	path, err := h.App.CloudflareService.DownloadBinary()
	if err != nil {
		h.App.Logger().Error("Manual cloudflared download failed", zap.Error(err))
		response.ToResponse(code.ErrorCloudflaredDownloadFailed.WithDetails(err.Error()))
		return
	}

	response.ToResponse(code.Success.WithData(gin.H{"path": path}).WithDetails("Cloudflared binary is ready"))
}
