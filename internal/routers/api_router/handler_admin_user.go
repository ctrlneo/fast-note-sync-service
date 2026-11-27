package api_router

import (
	"errors"

	"github.com/gin-gonic/gin"
	"github.com/haierkeys/fast-note-sync-service/internal/dto"
	pkgapp "github.com/haierkeys/fast-note-sync-service/pkg/app"
	"github.com/haierkeys/fast-note-sync-service/pkg/code"
	"go.uber.org/zap"
)

// CreateUser create a new user (requires admin privileges)
// @Summary Create a new user
// @Description Create a new user, requires admin privileges
// @Tags Config
// @Security UserAuthToken
// @Accept json
// @Produce json
// @Param params body dto.UserCreateRequest true "Config Parameters"
// @Success 200 {object} pkgapp.Res{data=dto.UserDTO} "Success"
// @Failure 403 {object} pkgapp.Res "Insufficient privileges"
// @Router /api/admin/users/create [post]
func (h *AdminControlHandler) CreateUser(c *gin.Context) {
	logger := h.App.Logger()
	response := pkgapp.NewResponse(c)
	params := &dto.UserCreateRequest{}

	if _, ok := h.requireAdmin(c, response); !ok {
		return
	}

	valid, errs := pkgapp.BindAndValid(c, params)
	if !valid {
		logger.Error("apiRouter.AdminControl.CreateUser.BindAndValid errs", zap.Error(errs))
		response.ToResponse(code.ErrorInvalidParams.WithDetails(errs.ErrorsToString()).WithData(errs.MapsToString()))
		return
	}

	userDTO, err := h.App.UserService.Create(c.Request.Context(), params)
	if err != nil {
		logger.Error("apiRouter.AdminControl.CreateUser.Create err", zap.Error(err))
		var codeErr *code.Code
		if errors.As(err, &codeErr) {
			response.ToResponse(codeErr)
		} else {
			response.ToResponse(code.ErrorUserRegister.WithDetails(err.Error()))
		}
		return
	}

	response.ToResponse(code.Success.WithData(userDTO))
}

// UpdateUser update a user (requires admin privileges)
// @Summary Update a user
// @Description Update a user, requires admin privileges
// @Tags Config
// @Security UserAuthToken
// @Accept json
// @Produce json
// @Param params body dto.UserUpdateRequest true "Config Parameters"
// @Success 200 {object} pkgapp.Res{data=dto.UserDTO} "Success"
// @Failure 403 {object} pkgapp.Res "Insufficient privileges"
// @Router /api/admin/users/update [post]
func (h *AdminControlHandler) UpdateUser(c *gin.Context) {
	cfg := h.App.Config()
	logger := h.App.Logger()
	response := pkgapp.NewResponse(c)
	params := &dto.UserUpdateRequest{}

	if _, ok := h.requireAdmin(c, response); !ok {
		return
	}

	valid, errs := pkgapp.BindAndValid(c, params)
	if !valid {
		logger.Error("apiRouter.AdminControl.UpdateUser.BindAndValid errs", zap.Error(errs))
		response.ToResponse(code.ErrorInvalidParams.WithDetails(errs.ErrorsToString()).WithData(errs.MapsToString()))
		return
	}

	// Prevent blocking an administrator
	if params.IsDeleted && params.UID == int64(cfg.User.AdminUID) {
		response.ToResponse(code.ErrorUserAdminBlock)
		return
	}

	err := h.App.UserService.Update(c.Request.Context(), params)
	if err != nil {
		logger.Error("apiRouter.AdminControl.UpdateUser.Update err", zap.Error(err))
		var codeErr *code.Code
		if errors.As(err, &codeErr) {
			response.ToResponse(codeErr)
		} else {
			response.ToResponse(code.ErrorUserUpdate.WithDetails(err.Error()))
		}
		return
	}

	response.ToResponse(code.SuccessUpdate)
}

// GetUsers retrieves all users info
// @Summary Get all users
// @Description Handle request to get all users.
// @Tags Config
// @Security UserAuthToken
// @Produce json
// @Param pagination query pkgapp.PaginationRequest true "Pagination Parameters"
// @Success 200 {object} pkgapp.Res{data=pkgapp.ListRes{list=[]dto.UserDTO}} "Success"
// @Failure 401 {object} pkgapp.Res "Unauthorized"
// @Router /api/admin/users/list [get]
func (h *AdminControlHandler) GetUsers(c *gin.Context) {
	response := pkgapp.NewResponse(c)
	logger := h.App.Logger()

	if _, ok := h.requireAdmin(c, response); !ok {
		return
	}

	pager := pkgapp.NewPager(c)
	userDTO, total, err := h.App.UserService.GetList(c.Request.Context(), pager)
	if err != nil {
		logger.Error("apiRouter.AdminControl.GetUsers.GetList err", zap.Error(err))
		response.ToResponse(code.ErrorUserNotFound)
		return
	}

	response.ToResponseList(code.Success, userDTO, int(total))
}
