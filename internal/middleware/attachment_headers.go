package middleware

import (
	"mime"
	"strings"

	"github.com/gin-gonic/gin"
)

// activeAttachmentMediaTypes lists MIME types that can execute scripts or active
// content when navigated to directly in a browser tab on the application origin.
var activeAttachmentMediaTypes = map[string]struct{}{
	"text/html":              {},
	"application/xhtml+xml":  {},
	"image/svg+xml":          {},
	"text/xml":               {},
	"application/xml":        {},
	"text/javascript":        {},
	"application/javascript": {},
	"application/ecmascript": {},
	"text/ecmascript":        {},
	"text/xsl":               {},
	"application/xslt+xml":   {},
}

// SetAttachmentSecurityHeaders sets defensive headers for served user attachments.
// It always disables MIME sniffing and applies a strict CSP sandbox to active
// document types (HTML, SVG, XML, JS) so direct navigation cannot execute scripts
// or access same-origin storage (e.g. WebGUI auth tokens), while preserving
// inline PDF/image/media rendering and WebGUI's sandboxed HTML iframe preview.
func SetAttachmentSecurityHeaders(c *gin.Context, contentType string) {
	c.Header("X-Content-Type-Options", "nosniff")

	mediaType := normalizeMediaType(contentType)
	if _, active := activeAttachmentMediaTypes[mediaType]; active || strings.HasSuffix(mediaType, "+xml") {
		c.Header("Content-Security-Policy", "sandbox")
	}
}

func normalizeMediaType(contentType string) string {
	trimmed := strings.TrimSpace(contentType)
	if trimmed == "" {
		return ""
	}
	if mediaType, _, err := mime.ParseMediaType(trimmed); err == nil {
		return strings.ToLower(mediaType)
	}
	if idx := strings.IndexByte(trimmed, ';'); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	return strings.ToLower(strings.TrimSpace(trimmed))
}
