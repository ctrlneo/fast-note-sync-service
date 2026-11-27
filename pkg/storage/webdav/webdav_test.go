package webdav

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestNewClient(t *testing.T) {
	// Verify SSRF protection blocks localhost and cloud metadata endpoints
	_, err := NewClient(&Config{
		Endpoint:   "http://localhost:8080/webdav",
		User:       "user",
		Password:   "password",
		CustomPath: "/my-notes",
	})
	assert.Error(t, err)

	_, err = NewClient(&Config{
		Endpoint:   "http://169.254.169.254/latest/meta-data/",
		User:       "user",
		Password:   "password",
		CustomPath: "/my-notes",
	})
	assert.Error(t, err)

	config := &Config{
		Endpoint:   "https://93.184.216.34/webdav",
		User:       "user",
		Password:   "password",
		CustomPath: "/my-notes",
	}

	client, err := NewClient(config)
	assert.NoError(t, err)
	assert.NotNil(t, client)
	assert.NotNil(t, client.Client)

	// Check cache using the composed key
	client2, err := NewClient(config)
	assert.NoError(t, err)
	assert.Equal(t, client, client2)
}

func TestWebDAV_SetModifiedTime_BlocksPrivateAndMetadataEndpoints(t *testing.T) {
	now := time.Now()

	loopback := &WebDAV{
		Config: &Config{
			Endpoint: "http://127.0.0.1:8080/webdav",
			User:     "u",
			Password: "p",
		},
	}
	assert.Error(t, loopback.setModifiedTime("/note.md", now))

	metadata := &WebDAV{
		Config: &Config{
			Endpoint: "http://169.254.169.254/latest/meta-data",
			User:     "u",
			Password: "p",
		},
	}
	assert.Error(t, metadata.setModifiedTime("/note.md", now))
}
