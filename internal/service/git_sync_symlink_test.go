package service

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/haierkeys/fast-note-sync-service/internal/domain"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestGitSyncService_BlocksSymlinkEscapeAndDotGitWrites(t *testing.T) {
	outsideDir := t.TempDir()
	wsDir := t.TempDir()

	outsideSecret := filepath.Join(outsideDir, "secret.txt")
	require.NoError(t, os.WriteFile(outsideSecret, []byte("original-secret"), 0600))

	// Simulate malicious symlinks checked out from an untrusted remote repository:
	// both escaping symlinks (pointing outside wsDir) and intra-workspace symlinks pointing into .git
	require.NoError(t, os.Symlink(outsideDir, filepath.Join(wsDir, "escape_dir")))
	require.NoError(t, os.Symlink(outsideSecret, filepath.Join(wsDir, "escape_file.md")))
	require.NoError(t, os.MkdirAll(filepath.Join(wsDir, ".git", "hooks"), 0755))
	gitConfigPath := filepath.Join(wsDir, ".git", "config")
	require.NoError(t, os.WriteFile(gitConfigPath, []byte("[core]\n\trepositoryformatversion = 0\n"), 0600))
	require.NoError(t, os.Symlink(".git", filepath.Join(wsDir, "dotgit_link")))

	svc := &gitSyncService{logger: zap.NewNop()}
	conf := &domain.GitSyncConfig{
		UID:             1,
		VaultID:         1,
		ConfigSyncRules: []string{"escape_dir", "escape_file.md", ".git", "dotgit_link"},
	}

	// Notes batch targeting symlinks (escaping + intra-repo .git link) and .git
	_, err := svc.processNotesBatch([]*domain.Note{
		{Path: "escape_dir/pwn.md", Content: "overwritten"},
		{Path: "escape_file.md", Content: "overwritten"},
		{Path: ".git/hooks/post-checkout", Content: "#!/bin/sh\necho pwned"},
		{Path: "dotgit_link/hooks/post-checkout", Content: "#!/bin/sh\necho pwned"},
		{Path: "dotgit_link/config", Action: domain.NoteActionDelete},
		{Path: "safe/normal.md", Content: "hello"},
	}, wsDir)
	require.NoError(t, err)

	// Settings batch targeting symlinks (write & delete) and .git
	_, err = svc.processSettingsBatch([]*domain.Setting{
		{Path: "escape_dir/pwn.json", Content: "{}"},
		{Path: "escape_file.md", Content: "overwritten"},
		{Path: ".git/config", Content: "pwned"},
		{Path: "dotgit_link/config", Content: "pwned"},
		{Path: "dotgit_link/config", Action: domain.SettingActionDelete},
	}, conf, wsDir)
	require.NoError(t, err)

	// Files batch targeting symlinks (write & delete) and .git
	srcAttachment := filepath.Join(t.TempDir(), "payload.bin")
	require.NoError(t, os.WriteFile(srcAttachment, []byte("payload"), 0600))
	_, err = svc.processFilesBatch([]*domain.File{
		{Path: "escape_dir/pwn.bin", SavePath: srcAttachment},
		{Path: "escape_file.md", SavePath: srcAttachment},
		{Path: ".git/hooks/pre-commit", SavePath: srcAttachment},
		{Path: "dotgit_link/hooks/pre-commit", SavePath: srcAttachment},
		{Path: "dotgit_link/config", Action: domain.FileActionDelete},
	}, conf, wsDir)
	require.NoError(t, err)

	// Verify outside files remain completely untouched
	secretBytes, err := os.ReadFile(outsideSecret)
	require.NoError(t, err)
	assert.Equal(t, "original-secret", string(secretBytes))

	_, err = os.Stat(filepath.Join(outsideDir, "pwn.md"))
	assert.True(t, os.IsNotExist(err))
	_, err = os.Stat(filepath.Join(outsideDir, "pwn.json"))
	assert.True(t, os.IsNotExist(err))
	_, err = os.Stat(filepath.Join(outsideDir, "pwn.bin"))
	assert.True(t, os.IsNotExist(err))

	// Verify .git metadata/hooks remain completely untouched
	_, err = os.Stat(filepath.Join(wsDir, ".git", "hooks", "post-checkout"))
	assert.True(t, os.IsNotExist(err))
	_, err = os.Stat(filepath.Join(wsDir, ".git", "hooks", "pre-commit"))
	assert.True(t, os.IsNotExist(err))
	gitConfigBytes, err := os.ReadFile(gitConfigPath)
	require.NoError(t, err)
	assert.Equal(t, "[core]\n\trepositoryformatversion = 0\n", string(gitConfigBytes))

	// Verify legitimate in-workspace note succeeded
	normalBytes, err := os.ReadFile(filepath.Join(wsDir, "safe", "normal.md"))
	require.NoError(t, err)
	assert.Equal(t, "hello", string(normalBytes))
}
