package api_router

import (
	"errors"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/haierkeys/fast-note-sync-service/internal/app"
	"github.com/haierkeys/fast-note-sync-service/internal/dto"
	pkgapp "github.com/haierkeys/fast-note-sync-service/pkg/app"
	"github.com/haierkeys/fast-note-sync-service/pkg/code"
	"github.com/haierkeys/fast-note-sync-service/pkg/util"
	"go.uber.org/zap"
)

// GetConfig retrieves admin configuration (requires admin privileges)
// @Summary Get full admin config
// @Description Get full system configuration information, requires admin privileges
// @Tags Config
// @Security UserAuthToken
// @Produce json
// @Success 200 {object} pkgapp.Res{data=dto.AdminConfig} "Success"
// @Failure 403 {object} pkgapp.Res "Insufficient privileges"
// @Router /api/admin/config [get]
func (h *AdminControlHandler) GetConfig(c *gin.Context) {
	response := pkgapp.NewResponse(c)
	if _, ok := h.requireAdmin(c, response); !ok {
		return
	}
	cfg := h.App.Config()

	data := &dto.AdminConfig{
		FontSet:                       &cfg.WebGUI.FontSet,
		RegisterIsEnable:              &cfg.User.RegisterIsEnable,
		FileChunkSize:                 &cfg.App.FileChunkSize,
		SoftDeleteRetentionTime:       &cfg.App.SoftDeleteRetentionTime,
		UploadSessionTimeout:          &cfg.App.UploadSessionTimeout,
		HistoryKeepVersions:           cfg.App.HistoryKeepVersions,
		HistorySaveDelay:              &cfg.App.HistorySaveDelay,
		AdminUID:                      &cfg.User.AdminUID,
		AuthTokenKey:                  &cfg.Security.AuthTokenKey,
		TokenExpiry:                   &cfg.Security.TokenExpiry,
		ShareTokenKey:                 &cfg.Security.ShareTokenKey,
		ShareTokenExpiry:              &cfg.Security.ShareTokenExpiry,
		PullSource:                    &cfg.App.PullSource,
		PullReleaseChannel:            &cfg.App.PullReleaseChannel,
		WebGUILoginTokenExpiry:        &cfg.Security.WebGUILoginTokenExpiry,
		WebGUILoginTokenBindIP:        cfg.Security.WebGUILoginTokenBindIP,
		CustomResponseHeaders:         &cfg.Server.CustomResponseHeaders,
		DefaultPageSize:               &cfg.App.DefaultPageSize,
		MaxPageSize:                   &cfg.App.MaxPageSize,
		DefaultContextTimeout:         &cfg.App.DefaultContextTimeout,
		TempPath:                      &cfg.App.TempPath,
		IsReturnSussess:               &cfg.App.IsReturnSussess,
		SyncLogRetentionTime:          &cfg.App.SyncLogRetentionTime,
		DownloadSessionTimeout:        &cfg.App.DownloadSessionTimeout,
		WorkerPoolMaxWorkers:          &cfg.App.WorkerPoolMaxWorkers,
		WorkerPoolQueueSize:           &cfg.App.WorkerPoolQueueSize,
		WriteQueueCapacity:            &cfg.App.WriteQueueCapacity,
		WriteQueueTimeout:             &cfg.App.WriteQueueTimeout,
		WriteQueueIdleTime:            &cfg.App.WriteQueueIdleTime,
		WebSocketReadMaxPayloadSize:   &cfg.App.WebSocketReadMaxPayloadSize,
		WebSocketWriteMaxPayloadSize:  &cfg.App.WebSocketWriteMaxPayloadSize,
		WebSocketParallelEnabled:      cfg.App.WebSocketParallelEnabled,
		WebSocketParallelGolimit:      &cfg.App.WebSocketParallelGolimit,
		WebSocketCheckUtf8Enabled:     cfg.App.WebSocketCheckUtf8Enabled,
		WebSocketCompressionEnabled:   cfg.App.WebSocketCompressionEnabled,
		WebSocketCompressionLevel:     &cfg.App.WebSocketCompressionLevel,
		WebSocketCompressionThreshold: &cfg.App.WebSocketCompressionThreshold,
		FtsBleveEnabled:               cfg.App.FtsBleveEnabled,
		FtsBleveStoreRaw:              cfg.App.FtsBleveStoreRaw,
		GitName:                       &cfg.Git.Name,
		GitEmail:                      &cfg.Git.Email,
		PipelineWindowUp:              cfg.App.PipelineWindowUp,
		PipelineWindowDown:            cfg.App.PipelineWindowDown,
	}

	response.ToResponse(code.Success.WithData(data))
}

// UpdateConfig updates admin configuration (requires admin privileges)
// @Summary Update admin config
// @Description Modify full system configuration information, requires admin privileges
// @Tags Config
// @Security UserAuthToken
// @Accept json
// @Produce json
// @Param params body dto.AdminConfig true "Config Parameters"
// @Success 200 {object} pkgapp.Res{data=dto.AdminConfig} "Success"
// @Failure 403 {object} pkgapp.Res "Insufficient privileges"
// @Router /api/admin/config [post]
func (h *AdminControlHandler) UpdateConfig(c *gin.Context) {
	params := &dto.AdminConfig{}
	response := pkgapp.NewResponse(c)
	cfg := h.App.Config()
	logger := h.App.Logger()

	valid, errs := pkgapp.BindAndValid(c, params)
	if !valid {
		logger.Error("apiRouter.WebGUI.UpdateConfig.BindAndValid err", zap.Error(errs))
		response.ToResponse(code.ErrorInvalidParams.WithDetails(errs.ErrorsToString()).WithData(errs.MapsToString()))
		return
	}

	if _, ok := h.requireAdmin(c, response); !ok {
		return
	}

	if err := validateAdminConfigDurations(params, logger); err != nil {
		response.ToResponse(err)
		return
	}

	applyAdminConfigUpdate(cfg, params, h.App.SetPullSourceMode)

	if err := cfg.Save(); err != nil {
		logger.Error("apiRouter.WebGUI.UpdateConfig.Save err", zap.Error(err))
		response.ToResponse(code.ErrorConfigSaveFailed)
		return
	}

	response.ToResponse(code.Success.WithData(params))
}

func validateAdminConfigDurations(params *dto.AdminConfig, logger *zap.Logger) *code.Code {
	if params.HistoryKeepVersions != nil && *params.HistoryKeepVersions > 0 && *params.HistoryKeepVersions < 100 {
		logger.Warn("apiRouter.WebGUI.UpdateConfig invalid historyKeepVersions",
			zap.Int("value", *params.HistoryKeepVersions))
		return code.ErrorInvalidParams.WithDetails("historyKeepVersions must be at least 100")
	}

	if params.HistorySaveDelay != nil && *params.HistorySaveDelay != "" {
		delay, err := util.ParseDuration(*params.HistorySaveDelay)
		if err != nil {
			logger.Warn("apiRouter.WebGUI.UpdateConfig invalid historySaveDelay format",
				zap.String("value", *params.HistorySaveDelay))
			return code.ErrorInvalidParams.WithDetails("historySaveDelay format invalid, e.g. 10s, 1m")
		}
		if delay < time.Second {
			logger.Warn("apiRouter.WebGUI.UpdateConfig historySaveDelay too small",
				zap.String("value", *params.HistorySaveDelay))
			return code.ErrorInvalidParams.WithDetails("historySaveDelay must be at least 1s")
		}
	}

	durationFields := []struct {
		field   string
		val     *string
		example string
	}{
		{"webguiLoginTokenExpiry", params.WebGUILoginTokenExpiry, "7d, 24h, 30m"},
		{"syncLogRetentionTime", params.SyncLogRetentionTime, "30d, 7d"},
		{"downloadSessionTimeout", params.DownloadSessionTimeout, "1h, 30m"},
		{"writeQueueTimeout", params.WriteQueueTimeout, "30s, 1m"},
		{"writeQueueIdleTime", params.WriteQueueIdleTime, "10m, 1h"},
	}
	for _, f := range durationFields {
		if f.val != nil && *f.val != "" {
			if _, err := util.ParseDuration(*f.val); err != nil {
				logger.Warn("apiRouter.WebGUI.UpdateConfig invalid duration format",
					zap.String("field", f.field),
					zap.String("value", *f.val))
				return code.ErrorInvalidParams.WithDetails(f.field + " format invalid, e.g. " + f.example)
			}
		}
	}
	return nil
}

func applyAdminConfigUpdate(cfg *app.AppConfig, params *dto.AdminConfig, onPullSourceChange func(string)) {
	if params.FontSet != nil {
		cfg.WebGUI.FontSet = *params.FontSet
	}
	if params.RegisterIsEnable != nil {
		cfg.User.RegisterIsEnable = *params.RegisterIsEnable
	}
	if params.FileChunkSize != nil {
		cfg.App.FileChunkSize = *params.FileChunkSize
	}
	if params.SoftDeleteRetentionTime != nil {
		cfg.App.SoftDeleteRetentionTime = *params.SoftDeleteRetentionTime
	}
	if params.UploadSessionTimeout != nil {
		cfg.App.UploadSessionTimeout = *params.UploadSessionTimeout
	}
	if params.HistoryKeepVersions != nil {
		cfg.App.HistoryKeepVersions = params.HistoryKeepVersions
	}
	if params.HistorySaveDelay != nil {
		cfg.App.HistorySaveDelay = *params.HistorySaveDelay
	}
	if params.AdminUID != nil {
		cfg.User.AdminUID = *params.AdminUID
	}
	if params.AuthTokenKey != nil {
		cfg.Security.AuthTokenKey = *params.AuthTokenKey
	}
	if params.TokenExpiry != nil {
		cfg.Security.TokenExpiry = *params.TokenExpiry
	}
	if params.ShareTokenKey != nil {
		cfg.Security.ShareTokenKey = *params.ShareTokenKey
	}
	if params.ShareTokenExpiry != nil {
		cfg.Security.ShareTokenExpiry = *params.ShareTokenExpiry
	}
	if params.PullSource != nil {
		cfg.App.PullSource = *params.PullSource
		if onPullSourceChange != nil {
			onPullSourceChange(*params.PullSource)
		}
	}
	if params.PullReleaseChannel != nil {
		cfg.App.PullReleaseChannel = *params.PullReleaseChannel
	}
	if params.WebGUILoginTokenExpiry != nil {
		cfg.Security.WebGUILoginTokenExpiry = *params.WebGUILoginTokenExpiry
	}
	if params.WebGUILoginTokenBindIP != nil {
		cfg.Security.WebGUILoginTokenBindIP = params.WebGUILoginTokenBindIP
	}
	if params.CustomResponseHeaders != nil {
		cfg.Server.CustomResponseHeaders = *params.CustomResponseHeaders
	}
	if params.DefaultPageSize != nil {
		cfg.App.DefaultPageSize = *params.DefaultPageSize
	}
	if params.MaxPageSize != nil {
		cfg.App.MaxPageSize = *params.MaxPageSize
	}
	if params.DefaultContextTimeout != nil {
		cfg.App.DefaultContextTimeout = *params.DefaultContextTimeout
	}
	if params.TempPath != nil {
		cfg.App.TempPath = *params.TempPath
	}
	if params.IsReturnSussess != nil {
		cfg.App.IsReturnSussess = *params.IsReturnSussess
	}
	if params.SyncLogRetentionTime != nil {
		cfg.App.SyncLogRetentionTime = *params.SyncLogRetentionTime
	}
	if params.DownloadSessionTimeout != nil {
		cfg.App.DownloadSessionTimeout = *params.DownloadSessionTimeout
	}
	if params.WorkerPoolMaxWorkers != nil {
		cfg.App.WorkerPoolMaxWorkers = *params.WorkerPoolMaxWorkers
	}
	if params.WorkerPoolQueueSize != nil {
		cfg.App.WorkerPoolQueueSize = *params.WorkerPoolQueueSize
	}
	if params.WriteQueueCapacity != nil {
		cfg.App.WriteQueueCapacity = *params.WriteQueueCapacity
	}
	if params.WriteQueueTimeout != nil {
		cfg.App.WriteQueueTimeout = *params.WriteQueueTimeout
	}
	if params.WriteQueueIdleTime != nil {
		cfg.App.WriteQueueIdleTime = *params.WriteQueueIdleTime
	}
	if params.WebSocketReadMaxPayloadSize != nil {
		cfg.App.WebSocketReadMaxPayloadSize = *params.WebSocketReadMaxPayloadSize
	}
	if params.WebSocketWriteMaxPayloadSize != nil {
		cfg.App.WebSocketWriteMaxPayloadSize = *params.WebSocketWriteMaxPayloadSize
	}
	if params.WebSocketParallelEnabled != nil {
		cfg.App.WebSocketParallelEnabled = params.WebSocketParallelEnabled
	}
	if params.WebSocketParallelGolimit != nil {
		cfg.App.WebSocketParallelGolimit = *params.WebSocketParallelGolimit
	}
	if params.WebSocketCheckUtf8Enabled != nil {
		cfg.App.WebSocketCheckUtf8Enabled = params.WebSocketCheckUtf8Enabled
	}
	if params.WebSocketCompressionEnabled != nil {
		cfg.App.WebSocketCompressionEnabled = params.WebSocketCompressionEnabled
	}
	if params.WebSocketCompressionLevel != nil {
		cfg.App.WebSocketCompressionLevel = *params.WebSocketCompressionLevel
	}
	if params.WebSocketCompressionThreshold != nil {
		cfg.App.WebSocketCompressionThreshold = *params.WebSocketCompressionThreshold
	}
	if params.FtsBleveEnabled != nil {
		cfg.App.FtsBleveEnabled = params.FtsBleveEnabled
	}
	if params.FtsBleveStoreRaw != nil {
		cfg.App.FtsBleveStoreRaw = params.FtsBleveStoreRaw
	}
	if params.GitName != nil {
		cfg.Git.Name = *params.GitName
	}
	if params.GitEmail != nil {
		cfg.Git.Email = *params.GitEmail
	}
	if params.PipelineWindowUp != nil {
		cfg.App.PipelineWindowUp = params.PipelineWindowUp
	}
	if params.PipelineWindowDown != nil {
		cfg.App.PipelineWindowDown = params.PipelineWindowDown
	}
}

// GetUserDatabaseConfig retrieves user database configuration (requires admin privileges)
// @Summary Get user database config
// @Description Get user database configuration information, requires admin privileges
// @Tags Config
// @Security UserAuthToken
// @Produce json
// @Success 200 {object} pkgapp.Res{data=dto.AdminUserDatabaseConfig} "Success"
// @Failure 403 {object} pkgapp.Res "Insufficient privileges"
// @Router /api/admin/config/user_database [get]
func (h *AdminControlHandler) GetUserDatabaseConfig(c *gin.Context) {
	response := pkgapp.NewResponse(c)
	if _, ok := h.requireAdmin(c, response); !ok {
		return
	}

	dbCfg := h.App.Config().UserDatabase
	maxIdleConns := 0
	if dbCfg.MaxIdleConns != nil {
		maxIdleConns = *dbCfg.MaxIdleConns
	}
	maxOpenConns := 0
	if dbCfg.MaxOpenConns != nil {
		maxOpenConns = *dbCfg.MaxOpenConns
	}
	data := &dto.AdminUserDatabaseConfig{
		Type:                dbCfg.Type,
		Path:                dbCfg.Path,
		UserName:            dbCfg.UserName,
		Password:            dbCfg.Password,
		Host:                dbCfg.Host,
		Port:                dbCfg.Port,
		Name:                dbCfg.Name,
		SSLMode:             dbCfg.SSLMode,
		Schema:              dbCfg.Schema,
		MaxIdleConns:        maxIdleConns,
		MaxOpenConns:        maxOpenConns,
		ConnMaxLifetime:     dbCfg.ConnMaxLifetime,
		ConnMaxIdleTime:     dbCfg.ConnMaxIdleTime,
		MaxWriteConcurrency: dbCfg.MaxWriteConcurrency,
		Charset:             dbCfg.Charset,
		ParseTime:           dbCfg.ParseTime,
	}
	response.ToResponse(code.Success.WithData(data))
}

// UpdateUserDatabaseConfig updates user database configuration (requires admin privileges)
// @Summary Update user database config
// @Description Modify user database configuration information, requires admin privileges
// @Tags Config
// @Security UserAuthToken
// @Accept json
// @Produce json
// @Param params body dto.AdminUserDatabaseConfig true "Config Parameters"
// @Success 200 {object} pkgapp.Res{data=dto.AdminUserDatabaseConfig} "Success"
// @Failure 403 {object} pkgapp.Res "Insufficient privileges"
// @Router /api/admin/config/user_database [post]
func (h *AdminControlHandler) UpdateUserDatabaseConfig(c *gin.Context) {
	params := &dto.AdminUserDatabaseConfig{}
	response := pkgapp.NewResponse(c)
	cfg := h.App.Config()
	logger := h.App.Logger()

	valid, errs := pkgapp.BindAndValid(c, params)
	if !valid {
		logger.Error("apiRouter.AdminControl.UpdateUserDatabaseConfig.BindAndValid err", zap.Error(errs))
		response.ToResponse(code.ErrorInvalidParams.WithDetails(errs.ErrorsToString()).WithData(errs.MapsToString()))
		return
	}

	if _, ok := h.requireAdmin(c, response); !ok {
		return
	}

	cfg.UserDatabase.Type = params.Type
	cfg.UserDatabase.Path = params.Path
	cfg.UserDatabase.UserName = params.UserName
	cfg.UserDatabase.Password = params.Password
	cfg.UserDatabase.Host = params.Host
	cfg.UserDatabase.Port = params.Port
	cfg.UserDatabase.Name = params.Name
	cfg.UserDatabase.SSLMode = params.SSLMode
	cfg.UserDatabase.Schema = params.Schema
	cfg.UserDatabase.MaxIdleConns = &params.MaxIdleConns
	cfg.UserDatabase.MaxOpenConns = &params.MaxOpenConns
	cfg.UserDatabase.ConnMaxLifetime = params.ConnMaxLifetime
	cfg.UserDatabase.ConnMaxIdleTime = params.ConnMaxIdleTime
	cfg.UserDatabase.MaxWriteConcurrency = params.MaxWriteConcurrency
	cfg.UserDatabase.Charset = params.Charset
	cfg.UserDatabase.ParseTime = params.ParseTime

	if params.Type == "mysql" {
		cfg.UserDatabase.Charset = "utf8mb4"
		cfg.UserDatabase.ParseTime = true
	}

	if params.Type == "sqlite" {
		enableQueue := true
		cfg.UserDatabase.EnableWriteQueue = &enableQueue
	} else if params.Type == "mysql" || params.Type == "postgres" {
		enableQueue := false
		cfg.UserDatabase.EnableWriteQueue = &enableQueue
	}

	if err := cfg.Save(); err != nil {
		logger.Error("apiRouter.AdminControl.UpdateUserDatabaseConfig.Save err", zap.Error(err))
		response.ToResponse(code.ErrorConfigSaveFailed)
		return
	}

	response.ToResponse(code.Success.WithData(params))
}

// ValidateUserDatabaseConfig tests user database connection (requires admin privileges)
// @Summary Test user database connection
// @Description Test if the provided database configuration can connect successfully, requires admin privileges
// @Tags Config
// @Security UserAuthToken
// @Accept json
// @Produce json
// @Param params body dto.AdminUserDatabaseConfig true "Config Parameters"
// @Success 200 {object} pkgapp.Res "Success"
// @Failure 400 {object} pkgapp.Res "Connection failed"
// @Router /api/admin/config/user_database/test [post]
func (h *AdminControlHandler) ValidateUserDatabaseConfig(c *gin.Context) {
	params := &dto.AdminUserDatabaseConfig{}
	response := pkgapp.NewResponse(c)
	logger := h.App.Logger()

	valid, errs := pkgapp.BindAndValid(c, params)
	if !valid {
		logger.Error("apiRouter.AdminControl.ValidateUserDatabaseConfig.BindAndValid err", zap.Error(errs))
		response.ToResponse(code.ErrorInvalidParams.WithDetails(errs.ErrorsToString()).WithData(errs.MapsToString()))
		return
	}

	if _, ok := h.requireAdmin(c, response); !ok {
		return
	}

	if err := h.adminService().ValidateUserDatabaseConfig(c.Request.Context(), params); err != nil {
		var codeErr *code.Code
		if errors.As(err, &codeErr) {
			response.ToResponse(codeErr)
		} else {
			response.ToResponse(code.Failed.WithDetails(err.Error()))
		}
		return
	}

	response.ToResponse(code.Success.WithDetails("Database connection and permission verification successful"))
}

// GetCloudflareConfig retrieves Cloudflare tunnel configuration (requires admin privileges)
// @Summary Get Cloudflare config
// @Description Get Cloudflare tunnel configuration, requires admin privileges
// @Tags Config
// @Security UserAuthToken
// @Produce json
// @Success 200 {object} pkgapp.Res{data=dto.AdminCloudflareConfig} "Success"
// @Failure 403 {object} pkgapp.Res "Insufficient privileges"
// @Router /api/admin/config/cloudflare [get]
func (h *AdminControlHandler) GetCloudflareConfig(c *gin.Context) {
	response := pkgapp.NewResponse(c)
	if _, ok := h.requireAdmin(c, response); !ok {
		return
	}
	cfg := h.App.Config()

	data := &dto.AdminCloudflareConfig{
		Enabled:    cfg.Cloudflare.Enabled,
		Token:      cfg.Cloudflare.Token,
		LogEnabled: cfg.Cloudflare.LogEnabled,
	}

	response.ToResponse(code.Success.WithData(data))
}

// UpdateCloudflareConfig updates Cloudflare tunnel configuration (requires admin privileges)
// @Summary Update Cloudflare config
// @Description Modify Cloudflare tunnel configuration, requires admin privileges
// @Tags Config
// @Security UserAuthToken
// @Accept json
// @Produce json
// @Param params body dto.AdminCloudflareConfig true "Config Parameters"
// @Success 200 {object} pkgapp.Res{data=dto.AdminCloudflareConfig} "Success"
// @Failure 403 {object} pkgapp.Res "Insufficient privileges"
// @Router /api/admin/config/cloudflare [post]
func (h *AdminControlHandler) UpdateCloudflareConfig(c *gin.Context) {
	params := &dto.AdminCloudflareConfig{}
	response := pkgapp.NewResponse(c)
	cfg := h.App.Config()
	logger := h.App.Logger()

	valid, errs := pkgapp.BindAndValid(c, params)
	if !valid {
		logger.Error("apiRouter.AdminControl.UpdateCloudflareConfig.BindAndValid err", zap.Error(errs))
		response.ToResponse(code.ErrorInvalidParams.WithDetails(errs.ErrorsToString()).WithData(errs.MapsToString()))
		return
	}

	if _, ok := h.requireAdmin(c, response); !ok {
		return
	}

	if params.Enabled && !h.App.CloudflareService.IsBinaryExist() {
		logger.Error("apiRouter.AdminControl.UpdateCloudflareConfig err: cloudflared binary not found")
		response.ToResponse(code.ErrorCloudflaredBinaryNotFound)
		return
	}

	cfg.Cloudflare.Enabled = params.Enabled
	cfg.Cloudflare.Token = params.Token
	cfg.Cloudflare.LogEnabled = params.LogEnabled

	if err := cfg.Save(); err != nil {
		logger.Error("apiRouter.AdminControl.UpdateCloudflareConfig.Save err", zap.Error(err))
		response.ToResponse(code.ErrorConfigSaveFailed)
		return
	}

	response.ToResponse(code.Success.WithData(params))
}
