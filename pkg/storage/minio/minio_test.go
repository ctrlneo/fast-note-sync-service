package minio

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNewClient(t *testing.T) {
	// Verify SSRF protection blocks localhost and metadata endpoints
	_, err := NewClient(&Config{
		Endpoint:        "http://localhost:9000",
		Region:          "us-east-1",
		BucketName:      "test-bucket",
		AccessKeyID:     "minio-ssrf-key",
		AccessKeySecret: "minio-ssrf-secret",
	})
	assert.Error(t, err)

	_, err = NewClient(&Config{
		Endpoint:        "http://169.254.169.254",
		Region:          "us-east-1",
		BucketName:      "test-bucket",
		AccessKeyID:     "minio-meta-key",
		AccessKeySecret: "minio-meta-secret",
	})
	assert.Error(t, err)

	config := &Config{
		Endpoint:        "https://93.184.216.34:9000",
		Region:          "us-east-1",
		BucketName:      "test-bucket",
		AccessKeyID:     "minio-test-key",
		AccessKeySecret: "minio-test-secret",
	}

	client, err := NewClient(config)
	assert.NoError(t, err)
	assert.NotNil(t, client)

	// Check cache
	client2, err := NewClient(config)
	assert.NoError(t, err)
	assert.Equal(t, client, client2)
}
