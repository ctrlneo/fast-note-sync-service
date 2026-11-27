package util

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsBlockedSSRFIP(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"172.31.250.2",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"100.100.100.200",
		"0.0.0.0",
		"::1",
		"fe80::1",
		"fc00::1",
		"fd12:3456::1",
		"::ffff:169.254.169.254",
		"::ffff:127.0.0.1",
		"64:ff9b::169.254.169.254",
		"64:ff9b::10.0.0.1",
	}
	for _, s := range blocked {
		ip := net.ParseIP(s)
		assert.NotNil(t, ip, "parse ip %s", s)
		assert.True(t, IsBlockedSSRFIP(ip), "expected blocked IP: %s", s)
	}

	allowed := []string{
		"8.8.8.8",
		"1.1.1.1",
		"93.184.216.34",
		"2606:2800:220:1:248:1893:25c8:1946",
	}
	for _, s := range allowed {
		ip := net.ParseIP(s)
		assert.NotNil(t, ip, "parse ip %s", s)
		assert.False(t, IsBlockedSSRFIP(ip), "expected allowed public IP: %s", s)
	}
}

func TestValidateOutboundURLAndMetadata(t *testing.T) {
	assert.Error(t, ValidateOutboundURL("http://169.254.169.254/opc/v2/instance/", []string{"http", "https"}))
	assert.Error(t, ValidateOutboundURL("http://localhost:9000/api", []string{"http", "https"}))
	assert.Error(t, ValidateOutboundURL("file:///etc/passwd", []string{"http", "https"}))
	assert.Error(t, ValidateOutboundURL("http://[::ffff:169.254.169.254]/", []string{"http", "https"}))
	assert.NoError(t, ValidateOutboundURL("https://93.184.216.34/repo.git", []string{"http", "https"}))

	assert.Error(t, ValidateNotCloudMetadataHost("169.254.169.254"))
	assert.Error(t, ValidateNotCloudMetadataHost("100.100.100.200"))
	assert.Error(t, ValidateNotCloudMetadataHost("metadata.google.internal"))
	assert.NoError(t, ValidateNotCloudMetadataHost("127.0.0.1"))
	assert.NoError(t, ValidateNotCloudMetadataHost("10.0.0.5"))
}

func TestSafeDialControlBlocksPrivate(t *testing.T) {
	assert.Error(t, SafeDialControl("tcp4", "169.254.169.254:80", nil))
	assert.Error(t, SafeDialControl("tcp4", "127.0.0.1:9000", nil))
	assert.Error(t, SafeDialControl("tcp6", "[::ffff:127.0.0.1]:9000", nil))
	assert.NoError(t, SafeDialControl("tcp4", "93.184.216.34:443", nil))
}
