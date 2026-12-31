package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestSetAttachmentSecurityHeaders(t *testing.T) {
	gin.SetMode(gin.TestMode)

	cases := []struct {
		name        string
		contentType string
		wantCSP     string
	}{
		{name: "html with charset", contentType: "text/html; charset=utf-8", wantCSP: "sandbox"},
		{name: "uppercase html", contentType: "TEXT/HTML", wantCSP: "sandbox"},
		{name: "svg", contentType: "image/svg+xml", wantCSP: "sandbox"},
		{name: "xhtml", contentType: "application/xhtml+xml", wantCSP: "sandbox"},
		{name: "rdf+xml", contentType: "application/rdf+xml", wantCSP: "sandbox"},
		{name: "atom+xml", contentType: "application/atom+xml; charset=utf-8", wantCSP: "sandbox"},
		{name: "xml", contentType: "application/xml; charset=utf-8", wantCSP: "sandbox"},
		{name: "javascript", contentType: "text/javascript; charset=utf-8", wantCSP: "sandbox"},
		{name: "pdf remains unsandboxed for viewer", contentType: "application/pdf", wantCSP: ""},
		{name: "png image", contentType: "image/png", wantCSP: ""},
		{name: "plain text", contentType: "text/plain; charset=utf-8", wantCSP: ""},
		{name: "empty", contentType: "", wantCSP: ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(http.MethodGet, "/api/share/file", nil)

			SetAttachmentSecurityHeaders(c, tc.contentType)

			if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Fatalf("X-Content-Type-Options = %q, want %q", got, "nosniff")
			}
			if got := rec.Header().Get("Content-Security-Policy"); got != tc.wantCSP {
				t.Fatalf("Content-Security-Policy = %q, want %q", got, tc.wantCSP)
			}
		})
	}
}
