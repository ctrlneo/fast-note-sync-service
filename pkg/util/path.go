// Package util provides common utility functions
// Package util 提供通用工具函数
package util

import (
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// ApplyDefaultFolder applies default folder prefix
// ApplyDefaultFolder 应用默认文件夹前缀
// When path does not contain "/" and defaultFolder is not empty, add defaultFolder as prefix to path
// 当 path 不包含 "/" 且 defaultFolder 非空时，将 defaultFolder 作为前缀添加到 path
// Example: ApplyDefaultFolder("note.md", "inbox") => "inbox/note.md"
// 例如: ApplyDefaultFolder("note.md", "inbox") => "inbox/note.md"
//
//	ApplyDefaultFolder("folder/note.md", "inbox") => "folder/note.md" (unchanged)
//	ApplyDefaultFolder("folder/note.md", "inbox") => "folder/note.md" (不变)
//	ApplyDefaultFolder("note.md", "") => "note.md" (unchanged)
//	ApplyDefaultFolder("note.md", "") => "note.md" (不变)
func ApplyDefaultFolder(path, defaultFolder string) string {
	if defaultFolder == "" || strings.Contains(path, "/") {
		return path
	}
	return strings.TrimSuffix(defaultFolder, "/") + "/" + path
}

// GeneratePathVariations generates all suffix variations of a path for backlink matching.
// Given "projects/test-backlinks/folder-a/note.md", returns:
// ["note", "folder-a/note", "test-backlinks/folder-a/note", "projects/test-backlinks/folder-a/note"]
// This allows matching links like [[note]], [[folder-a/note]], etc.
// GeneratePathVariations 生成路径的所有后缀变体，用于反向链接匹配。
// 给定 "projects/test-backlinks/folder-a/note.md"，返回：
// ["note", "folder-a/note", "test-backlinks/folder-a/note", "projects/test-backlinks/folder-a/note"]
// 这允许匹配类似 [[note]], [[folder-a/note]] 等链接。
func GeneratePathVariations(path string) []string {
	// Strip .md extension if present
	path = strings.TrimSuffix(path, ".md")

	if path == "" {
		return nil
	}

	parts := strings.Split(path, "/")
	if len(parts) == 0 {
		return nil
	}

	// Build progressively longer suffixes from right to left
	variations := make([]string, 0, len(parts))
	for i := len(parts) - 1; i >= 0; i-- {
		suffix := strings.Join(parts[i:], "/")
		variations = append(variations, suffix)
	}

	return variations
}

// ValidatePath checks if a path is safe (no directory traversal).
// Returns true if the path is valid, false if it contains "..", is absolute, or contains null bytes.
// ValidatePath 检查路径是否安全（无目录遍历）。
// 如果路径有效则返回 true，如果包含 ".."、是绝对路径或包含空字节则返回 false。
func ValidatePath(path string) bool {
	if path == "" {
		return false
	}
	if strings.Contains(path, "\x00") {
		return false
	}
	decoded, err := url.QueryUnescape(path)
	if err != nil {
		return false
	}
	if decoded != path {
		path = decoded
	}
	if filepath.IsAbs(path) {
		return false
	}
	cleaned := filepath.Clean(path)
	return !strings.Contains(cleaned, "..") && !strings.HasPrefix(cleaned, "/")
}

// ValidateRelativePath checks if a relative vault resource path is safe against directory traversal.
// Unlike ValidatePath, it does not fail on literal '%' characters common in Obsidian note names,
// and allows hidden files/folders such as ".obsidian/app.json" while rejecting ".." segments,
// absolute paths, Windows drive prefixes, and NUL bytes.
func ValidateRelativePath(p string) bool {
	if p == "" || strings.ContainsRune(p, '\x00') {
		return false
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\") || filepath.IsAbs(p) {
		return false
	}
	// Reject Windows drive prefix like C:...
	if len(p) >= 2 && p[1] == ':' && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) {
		return false
	}
	normalized := strings.ReplaceAll(p, "\\", "/")
	for _, seg := range strings.Split(normalized, "/") {
		if seg == ".." {
			return false
		}
	}
	cleaned := filepath.Clean(filepath.FromSlash(normalized))
	if cleaned == "." || cleaned == ".." || filepath.IsAbs(cleaned) || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}

// ValidateVaultName checks that a vault name cannot traverse directories or inject path separators.
func ValidateVaultName(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, "/\\\x00") || strings.Contains(name, "..") {
		return false
	}
	return true
}

// SanitizePathComponent sanitizes a single filename component (such as vault name in backup archive filename).
func SanitizePathComponent(name string) string {
	s := strings.TrimSpace(name)
	s = strings.NewReplacer("/", "_", "\\", "_", "..", "_", "\x00", "").Replace(s)
	if s == "" || s == "." {
		return "vault"
	}
	return s
}

// SafeJoin joins baseDir and relPath while guaranteeing the resolved target stays strictly inside baseDir.
func SafeJoin(baseDir, relPath string) (string, error) {
	if !ValidateRelativePath(relPath) {
		return "", fmt.Errorf("invalid relative path: %q", relPath)
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", err
	}
	normalized := strings.ReplaceAll(relPath, "\\", "/")
	target := filepath.Join(absBase, filepath.FromSlash(normalized))
	rel, err := filepath.Rel(absBase, target)
	if err != nil {
		return "", err
	}
	if rel == "." || rel == ".." || filepath.IsAbs(rel) || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes base directory: %q", relPath)
	}
	return target, nil
}

// SafeJoinAllowEmpty behaves like SafeJoin but allows an empty relPath (returning absBase).
func SafeJoinAllowEmpty(baseDir, relPath string) (string, error) {
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(relPath) == "" {
		return absBase, nil
	}
	return SafeJoin(absBase, relPath)
}

// SafeWorkspaceRelPath validates and normalizes a relative path for os.OpenRoot workspace operations.
// It rejects traversal, absolute paths, and writes targeting the .git metadata directory.
func SafeWorkspaceRelPath(relPath string) (string, error) {
	if !ValidateRelativePath(relPath) {
		return "", fmt.Errorf("invalid relative path: %q", relPath)
	}
	normalized := strings.ReplaceAll(relPath, "\\", "/")
	cleaned := filepath.Clean(filepath.FromSlash(normalized))
	slashClean := filepath.ToSlash(cleaned)
	if slashClean == "." || slashClean == ".." || strings.HasPrefix(slashClean, "../") || strings.HasPrefix(slashClean, "/") {
		return "", fmt.Errorf("path escapes workspace root: %q", relPath)
	}
	// Never allow synced content to overwrite .git internal metadata or hooks
	firstSeg := slashClean
	if idx := strings.IndexByte(slashClean, '/'); idx >= 0 {
		firstSeg = slashClean[:idx]
	}
	if strings.EqualFold(firstSeg, ".git") {
		return "", fmt.Errorf("access to .git directory is not allowed: %q", relPath)
	}
	return cleaned, nil
}

// NormalizePath normalizes path for cross-platform compatibility.
// Converts backslashes to forward slashes and cleans the path.
// NormalizePath 规范化路径以实现跨平台兼容性。
// 将反斜杠转换为正斜杠并清理路径。
func NormalizePath(path string) string {
	path = strings.ReplaceAll(path, "\\", "/")
	path = filepath.Clean(path)
	if strings.HasSuffix(path, "/") && len(path) > 1 {
		path = strings.TrimSuffix(path, "/")
	}
	return path
}

// CopyFile copies a file from src to dst
// CopyFile 将文件从 src 复制到 dst
func CopyFile(src, dst string) error {
	source, err := os.Open(src)
	if err != nil {
		return err
	}
	defer source.Close()

	destination, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer destination.Close()

	_, err = io.Copy(destination, source)
	return err
}

// MoveFile moves a file from src to dst, supporting cross-device move.
// MoveFile 将文件从 src 移动到 dst，支持跨设备移动。
func MoveFile(src, dst string) error {
	// Try rename first
	// 先尝试重命名
	err := os.Rename(src, dst)
	if err == nil {
		return nil
	}

	// Check if the error is "invalid cross-device link" (EXDEV)
	// On Windows, this might also show up differently or Rename might fail cross-vol
	// We fallback to Copy + Remove for any error to be safe, or we can check error string
	// On Linux, EXDEV error message contains "invalid cross-device link"
	if strings.Contains(err.Error(), "invalid cross-device link") ||
		strings.Contains(strings.ToLower(err.Error()), "cross-device") {
		// Copy file content
		if copyErr := CopyFile(src, dst); copyErr != nil {
			return copyErr
		}
		// Remove source file
		return os.Remove(src)
	}

	return err
}
