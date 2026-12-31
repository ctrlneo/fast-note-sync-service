package api_router

import (
	"os"

	"github.com/gin-gonic/gin"
	pkgapp "github.com/haierkeys/fast-note-sync-service/pkg/app"
	"github.com/haierkeys/fast-note-sync-service/pkg/code"
	"go.uber.org/zap"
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

// Upgrade rejects online self-upgrade requests in this independently maintained fork.
// @Summary Trigger server upgrade (disabled)
// @Description Online self-upgrade is disabled; build and deploy updates manually
// @Tags System
// @Produce json
// @Security UserAuthToken
// @Router /api/admin/upgrade [get]
func (h *AdminControlHandler) Upgrade(c *gin.Context) {
	response := pkgapp.NewResponse(c)
	if _, ok := h.requireAdmin(c, response); !ok {
		return
	}

	h.App.Logger().Warn("apiRouter.AdminControl.Upgrade blocked: online self-upgrade is disabled")
	response.ToResponse(code.Failed.WithDetails("Online self-upgrade is disabled in this self-hosted fork; please build and deploy updates manually"))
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
		h.App.Logger().Error("apiRouter.AdminControl.Restart.Executable err", zap.Error(err))
		h.respondError(c, code.Failed, err)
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

// CloudflaredTunnelDownload rejects automatic cloudflared binary downloads in this self-hosted fork.
// @Summary Download cloudflared binary (disabled)
// @Description Automatic cloudflared binary download is disabled; install cloudflared manually if needed
// @Tags System
// @Security UserAuthToken
// @Produce json
// @Router /api/admin/cloudflared_tunnel_download [get]
func (h *AdminControlHandler) CloudflaredTunnelDownload(c *gin.Context) {
	response := pkgapp.NewResponse(c)
	if _, ok := h.requireAdmin(c, response); !ok {
		return
	}

	h.App.Logger().Warn("apiRouter.AdminControl.CloudflaredTunnelDownload blocked: automatic cloudflared download is disabled")
	response.ToResponse(code.Failed.WithDetails("Automatic cloudflared binary download is disabled in this self-hosted fork; please install cloudflared manually if needed"))
}
