package api_router

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/haierkeys/fast-note-sync-service/internal/app"
	"github.com/haierkeys/fast-note-sync-service/internal/dto"
	pkgapp "github.com/haierkeys/fast-note-sync-service/pkg/app"
	"github.com/haierkeys/fast-note-sync-service/pkg/code"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAdminControlHandler_AdminUIDZeroDeniesAllUsers(t *testing.T) {
	testApp := app.NewTestApp(&app.Services{})
	testApp.Config().User.AdminUID = 0
	wss := pkgapp.NewWebsocketServer(pkgapp.WSConfig{}, testApp)
	handler := NewAdminControlHandler(testApp, wss)

	// CheckAdmin must report isAdmin=false when AdminUID==0
	c, w := newAdminTestContext("GET", "/api/admin/check", "", 1)
	handler.CheckAdmin(c)
	require.Equal(t, http.StatusOK, w.Code)

	var checkResp struct {
		Code int                    `json:"code"`
		Data dto.AdminCheckResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &checkResp))
	assert.Equal(t, code.Success.Code(), checkResp.Code)
	assert.False(t, checkResp.Data.IsAdmin, "AdminUID=0 must not treat UID 1 as admin")

	// GetConfig must deny UID 1 when AdminUID==0
	c2, w2 := newAdminTestContext("GET", "/api/admin/config", "", 1)
	handler.GetConfig(c2)
	assertResponseCode(t, w2, code.ErrorUserIsNotAdmin.Code())
}

func TestAdminControlHandler_AdminUIDEnforcesExactMatch(t *testing.T) {
	testApp := app.NewTestApp(&app.Services{})
	testApp.Config().User.AdminUID = 1
	wss := pkgapp.NewWebsocketServer(pkgapp.WSConfig{}, testApp)
	handler := NewAdminControlHandler(testApp, wss)

	// UID 1 is admin
	c1, w1 := newAdminTestContext("GET", "/api/admin/check", "", 1)
	handler.CheckAdmin(c1)
	var resp1 struct {
		Data dto.AdminCheckResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w1.Body.Bytes(), &resp1))
	assert.True(t, resp1.Data.IsAdmin)

	// UID 2 is denied
	c2, w2 := newAdminTestContext("GET", "/api/admin/config", "", 2)
	handler.GetConfig(c2)
	assertResponseCode(t, w2, code.ErrorUserIsNotAdmin.Code())
}
