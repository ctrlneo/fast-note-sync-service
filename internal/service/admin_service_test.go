package service

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/haierkeys/fast-note-sync-service/internal/dto"
	"github.com/haierkeys/fast-note-sync-service/pkg/code"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestAdminService_ValidateUserDatabaseConfig_BlocksCloudMetadataHost(t *testing.T) {
	svc := NewAdminService(zap.NewNop())

	err := svc.ValidateUserDatabaseConfig(context.Background(), &dto.AdminUserDatabaseConfig{
		Type: "mysql",
		Host: "169.254.169.254",
		Port: 3306,
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, code.ErrorInvalidParams)
}

func TestAdminService_ValidateUserDatabaseConfig_SQLiteSuccess(t *testing.T) {
	svc := NewAdminService(zap.NewNop())
	dbPath := filepath.Join(t.TempDir(), "test_user.sqlite3")

	err := svc.ValidateUserDatabaseConfig(context.Background(), &dto.AdminUserDatabaseConfig{
		Type: "sqlite",
		Path: dbPath,
	})
	require.NoError(t, err)
}

func TestAdminService_RunManualGC(t *testing.T) {
	svc := NewAdminService(zap.NewNop())
	res := svc.RunManualGC()
	assert.GreaterOrEqual(t, res.Duration.Nanoseconds(), int64(0))
}

func TestExtractUpgradeBinary_IgnoresNonRegularAndExtractsBinary(t *testing.T) {
	dir := t.TempDir()
	tarPath := filepath.Join(dir, "release.tar.gz")

	f, err := os.Create(tarPath)
	require.NoError(t, err)
	gzw := gzip.NewWriter(f)
	tw := tar.NewWriter(gzw)

	// First add a malicious symlink with the same basename — must be skipped.
	require.NoError(t, tw.WriteHeader(&tar.Header{
		Name:     "subdir/fast-note-sync-service",
		Typeflag: tar.TypeSymlink,
		Linkname: "/etc/passwd",
		Mode:     0777,
	}))

	// Then add the real regular binary entry.
	payload := []byte("fake-elf-binary-payload")
	require.NoError(t, tw.WriteHeader(&tar.Header{
		Name:     "bin/fast-note-sync-service",
		Typeflag: tar.TypeReg,
		Size:     int64(len(payload)),
		Mode:     0755,
	}))
	_, err = tw.Write(payload)
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gzw.Close())
	require.NoError(t, f.Close())

	outDir := filepath.Join(dir, "out")
	require.NoError(t, os.MkdirAll(outDir, 0755))

	require.NoError(t, extractUpgradeBinary(tarPath, outDir, "fast-note-sync-service"))

	got, err := os.ReadFile(filepath.Join(outDir, "fast-note-sync-service"))
	require.NoError(t, err)
	assert.Equal(t, payload, got)
}
