package webdav

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestNewClient_PasswordChangeDoesNotReuseStaleClient(t *testing.T) {
	first, err := NewClient(&Config{Endpoint: "https://93.184.216.34/webdav-cache-test", User: "cache-user", Password: "old-password"})
	require.NoError(t, err)
	second, err := NewClient(&Config{Endpoint: "https://93.184.216.34/webdav-cache-test", User: "cache-user", Password: "new-password"})
	require.NoError(t, err)
	require.NotSame(t, first, second)
	require.Equal(t, "new-password", second.Config.Password)
}
