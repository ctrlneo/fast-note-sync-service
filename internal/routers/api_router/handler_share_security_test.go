package api_router

import (
	"testing"

	"github.com/haierkeys/fast-note-sync-service/internal/domain"
	"github.com/haierkeys/fast-note-sync-service/internal/dto"
	svcmocks "github.com/haierkeys/fast-note-sync-service/internal/service/mocks"
	"github.com/haierkeys/fast-note-sync-service/pkg/code"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
)

func TestShareHandler_EnforcesNoteVsFileRBAC(t *testing.T) {
	// 1. note_w-only token cannot share an attachment file
	mockSvc := new(svcmocks.MockShareService)
	handler := newTestShareHandler(mockSvc, nil)
	c, w := newShareTestContext("POST", "/api/share", `{"vault":"main","path":"secret.pdf","pathHash":"h1"}`, 1)
	c.Set("scope", "p:rest c:ObsidianPlugin f:note_w")
	c.Set("req_client_type", "ObsidianPlugin")

	handler.Create(c)
	assertResponseCode(t, w, code.ErrorAuthTokenScopeRestricted.Code())
	mockSvc.AssertNotCalled(t, "ShareGenerate", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)

	// 2. file_w-only token CAN share an attachment file, CANNOT share a note
	mockSvc2 := new(svcmocks.MockShareService)
	mockSvc2.On("ShareGenerate", mock.Anything, int64(1), "main", "photo.png", "h2", "", int64(0)).
		Return(&dto.ShareCreateResponse{ID: 2, Type: "file", Token: "tok-file"}, nil)
	handler2 := newTestShareHandler(mockSvc2, nil)

	cFile, wFile := newShareTestContext("POST", "/api/share", `{"vault":"main","path":"photo.png","pathHash":"h2"}`, 1)
	cFile.Set("scope", "p:rest c:ObsidianPlugin f:file_w")
	cFile.Set("req_client_type", "ObsidianPlugin")
	handler2.Create(cFile)
	assertResponseCode(t, wFile, code.Success.Code())
	mockSvc2.AssertExpectations(t)

	cNote, wNote := newShareTestContext("POST", "/api/share", `{"vault":"main","path":"secret.md","pathHash":"h3"}`, 1)
	cNote.Set("scope", "p:rest c:ObsidianPlugin f:file_w")
	cNote.Set("req_client_type", "ObsidianPlugin")
	handler2.Create(cNote)
	assertResponseCode(t, wNote, code.ErrorAuthTokenScopeRestricted.Code())

	// 3. note_r-only token listing shares filters out file shares AND mixed note+file shares
	mockSvc3 := new(svcmocks.MockShareService)
	mockSvc3.On("ListShares", mock.Anything, int64(1), "created_at", "desc", mock.AnythingOfType("*app.Pager"), "").
		Return([]*dto.ShareListItem{
			{ID: 1, ResType: "note", VaultName: "main", Title: "Public Note", Resources: map[string][]string{"note": {"1"}}},
			{ID: 2, ResType: "file", VaultName: "main", Title: "Secret.pdf", Resources: map[string][]string{"file": {"2"}}},
			{ID: 3, ResType: "note", VaultName: "main", Title: "Mixed Note", Resources: map[string][]string{"note": {"3"}, "file": {"9"}}},
		}, 3, nil)
	handler3 := newTestShareHandler(mockSvc3, nil)
	cList, wList := newShareTestContext("GET", "/api/shares?sort_by=created_at&sort_order=desc", "", 1)
	cList.Set("scope", "p:rest c:ObsidianPlugin f:note_r")
	cList.Set("req_client_type", "ObsidianPlugin")
	handler3.List(cList)
	assertResponseCode(t, wList, code.Success.Code())
	assert.Contains(t, wList.Body.String(), "Public Note")
	assert.NotContains(t, wList.Body.String(), "Secret.pdf")
	assert.NotContains(t, wList.Body.String(), "Mixed Note")

	// 4. note_w-only token cannot cancel a file share by ID
	mockSvc4 := new(svcmocks.MockShareService)
	mockSvc4.On("GetShareResourceMeta", mock.Anything, int64(1), int64(99)).Return("main", "file", nil)
	handler4 := newTestShareHandler(mockSvc4, nil)
	cCancel, wCancel := newShareTestContext("DELETE", "/api/share", `{"id":99,"vault":"main"}`, 1)
	cCancel.Set("scope", "p:rest c:ObsidianPlugin f:note_w")
	cCancel.Set("req_client_type", "ObsidianPlugin")
	handler4.Cancel(cCancel)
	assertResponseCode(t, wCancel, code.ErrorAuthTokenScopeRestricted.Code())
	mockSvc4.AssertNotCalled(t, "StopShare", mock.Anything, mock.Anything, mock.Anything)

	// 5. note_w-only token cannot create/fetch short link for a mixed note+file share
	mockSvc5 := new(svcmocks.MockShareService)
	mockSvc5.On("GetShareByPath", mock.Anything, int64(1), "main", "h-mixed").Return(&domain.UserShare{
		ID:        55,
		ResType:   "note",
		Resources: map[string][]string{"note": {"5"}, "file": {"12"}},
		ShortLink: "https://sink.cool/abc",
	}, nil)
	handler5 := newTestShareHandler(mockSvc5, nil)
	cShort, wShort := newShareTestContext("POST", "/api/share/short_link", `{"vault":"main","path":"mixed.md","pathHash":"h-mixed"}`, 1)
	cShort.Set("scope", "p:rest c:ObsidianPlugin f:note_w")
	cShort.Set("req_client_type", "ObsidianPlugin")
	handler5.CreateShortLink(cShort)
	assertResponseCode(t, wShort, code.ErrorAuthTokenScopeRestricted.Code())
	mockSvc5.AssertNotCalled(t, "CreateShortLink", mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything, mock.Anything)
}
