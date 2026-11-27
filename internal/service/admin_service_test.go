package service

import (
	"context"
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
