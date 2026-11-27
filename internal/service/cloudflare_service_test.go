package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestCloudflareService_DownloadBinary_Disabled(t *testing.T) {
	svc := NewCloudflareService(zap.NewNop())

	path, err := svc.DownloadBinary()
	require.Error(t, err)
	assert.Empty(t, path)
	assert.Contains(t, err.Error(), "disabled")
}

func TestCloudflareService_Start_FailsWithoutAutoDownloadWhenBinaryMissing(t *testing.T) {
	// Run inside an isolated empty working directory so no pre-installed binary exists.
	t.Chdir(t.TempDir())

	svc := NewCloudflareService(zap.NewNop())
	err := svc.Start(context.Background(), "dummy-token", false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "automatic download is disabled")
	assert.False(t, svc.IsBinaryExist())
}
