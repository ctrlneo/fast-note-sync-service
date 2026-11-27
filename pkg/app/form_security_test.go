package app

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
)

func TestRequestParamValuesAndBindAndValid_BlocksVaultParameterPollution(t *testing.T) {
	gin.SetMode(gin.TestMode)

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	req := httptest.NewRequest(http.MethodPost, "/api/note?vault=allowed", strings.NewReader(`{"vault":"secret","path":"a.md"}`))
	req.Header.Set("Content-Type", "application/json")
	c.Request = req
	c.Set("vaults", "allowed")

	vals := RequestParamValues(c, "vault")
	assert.ElementsMatch(t, []string{"allowed", "secret"}, vals)

	var dto struct {
		Vault string `json:"vault"`
		Path  string `json:"path"`
	}
	valid, errs := BindAndValid(c, &dto)
	assert.False(t, valid, "BindAndValid must reject DTO vault outside token allowlist")
	assert.NotEmpty(t, errs)

	// Verify trailing/leading spaces on Vault are NOT trimmed away during allowlist verification
	w2 := httptest.NewRecorder()
	c2, _ := gin.CreateTestContext(w2)
	req2 := httptest.NewRequest(http.MethodPost, "/api/note", strings.NewReader(`{"vault":"allowed ","path":"a.md"}`))
	req2.Header.Set("Content-Type", "application/json")
	c2.Request = req2
	c2.Set("vaults", "allowed")

	vals2 := RequestParamValues(c2, "vault")
	assert.Equal(t, []string{"allowed "}, vals2)

	var dto2 struct {
		Vault string `json:"vault"`
		Path  string `json:"path"`
	}
	valid2, errs2 := BindAndValid(c2, &dto2)
	assert.False(t, valid2, "vault with trailing space must not match allowlist entry without trailing space")
	assert.NotEmpty(t, errs2)
}

func TestRequestParamValuesAndBindAndValid_RejectsOversizedJSONBody(t *testing.T) {
	gin.SetMode(gin.TestMode)

	// Build a JSON body slightly exceeding MaxJSONBodyBytes
	prefix := []byte(`{"vault":"secret","content":"`)
	suffix := []byte(`"}`)
	padLen := int(MaxJSONBodyBytes) + 64
	payload := make([]byte, 0, len(prefix)+padLen+len(suffix))
	payload = append(payload, prefix...)
	payload = append(payload, bytes.Repeat([]byte("a"), padLen)...)
	payload = append(payload, suffix...)

	t.Run("RequestParamValues fails closed for downstream BindAndValid", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		req := httptest.NewRequest(http.MethodPost, "/api/note", bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		c.Request = req

		_ = RequestParamValues(c, "vault")

		var dto struct {
			Vault   string `json:"vault"`
			Content string `json:"content"`
		}
		valid, errs := BindAndValid(c, &dto)
		assert.False(t, valid)
		assert.Contains(t, errs.ErrorsToString(), "request body too large")
	})

	t.Run("BindAndValid directly rejects oversized JSON body", func(t *testing.T) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		req := httptest.NewRequest(http.MethodPost, "/api/note", bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		c.Request = req

		var dto struct {
			Vault   string `json:"vault"`
			Content string `json:"content"`
		}
		valid, errs := BindAndValid(c, &dto)
		assert.False(t, valid)
		assert.Contains(t, errs.ErrorsToString(), "request body too large")
	})
}
