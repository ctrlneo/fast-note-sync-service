package dao

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/haierkeys/fast-note-sync-service/internal/config"
	"github.com/haierkeys/fast-note-sync-service/pkg/writequeue"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"gorm.io/gorm"
)

func TestNoteTagRepository_ScopeIncludesBothAndUsesWriteQueue(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	mainDB, err := gorm.Open(sqlite.Open(filepath.Join(tmpDir, "main.sqlite3")), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := mainDB.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlDB.Close() })

	enableQueue := true
	userCfg := &config.DatabaseConfig{
		Type:             "sqlite",
		Path:             filepath.Join(tmpDir, "user.sqlite3"),
		EnableWriteQueue: &enableQueue,
	}
	wqCfg := writequeue.DefaultConfig()
	wqMgr := writequeue.New(&wqCfg, zap.NewNop())
	t.Cleanup(func() { _ = wqMgr.Shutdown(context.Background()) })

	d := New(mainDB, ctx,
		WithConfig(userCfg),
		WithUserDatabaseConfig(userCfg),
		WithWriteQueueManager(wqMgr),
		WithLogger(zap.NewNop()),
	)
	repo := NewNoteTagRepository(d)

	require.NoError(t, repo.ReplaceForNote(ctx, 1, []string{"fm-only"}, 10, 1, TagSourceFrontmatter))
	require.NoError(t, repo.ReplaceForNote(ctx, 2, []string{"inline-only"}, 10, 1, TagSourceInline))
	require.NoError(t, repo.ReplaceForNote(ctx, 3, []string{"shared"}, 10, 1, TagSourceBoth))

	fmTags, err := repo.ListByVault(ctx, 10, 1, "", "frontmatter", 0)
	require.NoError(t, err)
	fmNames := make([]string, 0, len(fmTags))
	for _, tc := range fmTags {
		fmNames = append(fmNames, tc.Tag)
	}
	assert.ElementsMatch(t, []string{"fm-only", "shared"}, fmNames)

	inlineTags, err := repo.ListByVault(ctx, 10, 1, "", "inline", 0)
	require.NoError(t, err)
	inlineNames := make([]string, 0, len(inlineTags))
	for _, tc := range inlineTags {
		inlineNames = append(inlineNames, tc.Tag)
	}
	assert.ElementsMatch(t, []string{"inline-only", "shared"}, inlineNames)

	allTags, err := repo.ListByVault(ctx, 10, 1, "", "all", 0)
	require.NoError(t, err)
	assert.Len(t, allTags, 3)

	require.NoError(t, repo.DeleteByNoteID(ctx, 3, 1))
	got, err := repo.GetTagsByNoteID(ctx, 3, 1)
	require.NoError(t, err)
	assert.Empty(t, got)
}
