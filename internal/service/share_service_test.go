// Package service implements the business logic layer.
// Package service 实现业务逻辑层。
package service

import (
	"context"
	"testing"

	"github.com/haierkeys/fast-note-sync-service/internal/domain"
	"github.com/stretchr/testify/assert"
)

// TestExtractSharedNoteFileRefs verifies that all image/file refs in markdown content are extracted.
// TestExtractSharedNoteFileRefs 验证 markdown 内容中所有图片/文件引用都被正确提取。
func TestExtractSharedNoteFileRefs(t *testing.T) {
	content := `
![[assets/photo.png|240]]
![inline](../images/demo.jpg "title")
<img src="./img/html.png" alt="demo">
`
	refs := extractSharedNoteFileRefs(content)

	expected := map[string]struct{}{
		"assets/photo.png":   {},
		"../images/demo.jpg": {},
		"./img/html.png":     {},
	}

	assert.Len(t, refs, len(expected), "should extract exactly %d file refs", len(expected))

	for _, ref := range refs {
		_, ok := expected[ref]
		assert.True(t, ok, "unexpected ref extracted: %s", ref)
	}
}

// TestBuildSharePathCandidates verifies that relative image paths are resolved correctly.
// TestBuildSharePathCandidates 验证相对图片路径被正确解析为候选路径。
func TestBuildSharePathCandidates(t *testing.T) {
	candidates := buildSharePathCandidates("notes/daily/today.md", "../images/demo.png")
	expected := []string{"notes/images/demo.png"}

	assert.Equal(t, expected, candidates, "resolved path candidates should match")
}

// TestRewriteMarkdownImageLinks verifies that markdown image links are rewritten to share URLs.
// TestRewriteMarkdownImageLinks 验证 markdown 图片链接被重写为分享 URL。
func TestRewriteMarkdownImageLinks(t *testing.T) {
	content := `![demo](./images/demo.png "title")`
	fileRefs := map[string]*domain.File{
		"./images/demo.png": {ID: 42},
	}

	rewritten := rewriteMarkdownImageLinks(content, fileRefs, "share-token", "pwd")
	expected := `![demo](/api/share/file?id=42&share_token=share-token&password=pwd "title")`

	assert.Equal(t, expected, rewritten, "image links should be rewritten to share API URLs")
}

func TestBuildSharedFileAPIURLAndHTMLEscaping(t *testing.T) {
	u := buildSharedFileAPIURL(7, "tok&x=1", `p" onclick="alert(1)`)
	assert.NotContains(t, u, `"`)
	assert.Contains(t, u, "share_token=tok%26x%3D1")
	assert.Contains(t, u, "password=p%22+onclick%3D%22alert%281%29")

	fileRefs := map[string]*domain.File{
		"./a.png": {ID: 7, Path: "a.png"},
	}
	out := rewriteHTMLImageSources(`<img src="./a.png" alt="x">`, fileRefs, "tok", `a"b`)
	assert.Contains(t, out, "&amp;share_token=tok&amp;password=a%22b")
}

func TestAllowSharedNoteFilesContextDefaultAndOverride(t *testing.T) {
	ctx := context.Background()
	assert.True(t, allowSharedNoteFilesFromContext(ctx))
	assert.False(t, allowSharedNoteFilesFromContext(WithAllowSharedNoteFiles(ctx, false)))
	assert.True(t, allowSharedNoteFilesFromContext(WithAllowSharedNoteFiles(ctx, true)))
}
