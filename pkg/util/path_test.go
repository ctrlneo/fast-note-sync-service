package util

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateRelativePath(t *testing.T) {
	valid := []string{
		"note.md",
		"folder/sub/note.md",
		".obsidian/app.json",
		".obsidian/plugins/my-plugin/data.json",
		"100% done/file (1).md",
		"笔记/2026-01/测试..文档.md",
	}
	for _, p := range valid {
		assert.True(t, ValidateRelativePath(p), "expected valid path: %q", p)
	}

	invalid := []string{
		"",
		"..",
		"../secret.md",
		"a/../../secret.md",
		`a\..\secret.md`,
		"/etc/passwd",
		`\windows\system32`,
		"C:/Windows/win.ini",
		"note\x00.md",
		".",
	}
	for _, p := range invalid {
		assert.False(t, ValidateRelativePath(p), "expected invalid path: %q", p)
	}
}

func TestValidateVaultName(t *testing.T) {
	assert.True(t, ValidateVaultName("My Vault 2026"))
	assert.True(t, ValidateVaultName("个人笔记"))
	assert.False(t, ValidateVaultName(""))
	assert.False(t, ValidateVaultName(".."))
	assert.False(t, ValidateVaultName("a/b"))
	assert.False(t, ValidateVaultName(`a\b`))
	assert.False(t, ValidateVaultName("vault\x00name"))
}

func TestSafeJoin(t *testing.T) {
	base := t.TempDir()

	joined, err := SafeJoin(base, "notes/sub/test.md")
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(base, "notes", "sub", "test.md"), joined)

	_, err = SafeJoin(base, "../outside.txt")
	assert.Error(t, err)

	_, err = SafeJoin(base, "a/../../outside.txt")
	assert.Error(t, err)

	_, err = SafeJoin(base, "/etc/passwd")
	assert.Error(t, err)

	baseOnly, err := SafeJoinAllowEmpty(base, "")
	require.NoError(t, err)
	assert.Equal(t, filepath.Clean(base), baseOnly)
}
