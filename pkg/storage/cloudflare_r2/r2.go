package cloudflare_r2

import (
	"fmt"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/feature/s3/transfermanager"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/haierkeys/fast-note-sync-service/pkg/util"
)

func validateAccountID(accountID string) error {
	if accountID == "" {
		return fmt.Errorf("Invalid R2 AccountID: AccountID is empty. The AccountID should be your Cloudflare Account ID (a hex string like abc123def456), not a custom domain. You can find your Account ID in the Cloudflare R2 dashboard settings.")
	}
	for _, c := range accountID {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return fmt.Errorf("Invalid R2 AccountID format '%s'. The AccountID should be your Cloudflare Account ID (a hex string like abc123def456), not a custom domain. You can find your Account ID in the Cloudflare R2 dashboard settings.", accountID)
		}
	}
	return nil
}

func cacheKey(conf *Config) string {
	return conf.AccessKeyID + ":" + conf.AccessKeySecret + ":" + conf.AccountID
}

type Config struct {
	AccountID       string `yaml:"account-id"`
	BucketName      string `yaml:"bucket-name"`
	AccessKeyID     string `yaml:"access-key-id"`
	AccessKeySecret string `yaml:"access-key-secret"`
	CustomPath      string `yaml:"custom-path"`
}

type R2 struct {
	S3Client        *s3.Client
	TransferManager *transfermanager.Client
	Config          *Config
}

var (
	clientsMu sync.RWMutex
	clients   = make(map[string]*R2)
)

const maxCachedClients = 128

func NewClient(conf *Config) (*R2, error) {
	var accountId = conf.AccountID
	var accessKeyId = conf.AccessKeyID
	var accessKeySecret = conf.AccessKeySecret

	if err := validateAccountID(accountId); err != nil {
		return nil, err
	}

	key := cacheKey(conf)
	clientsMu.RLock()
	if existing, ok := clients[key]; ok {
		clientsMu.RUnlock()
		return existing, nil
	}
	clientsMu.RUnlock()

	cfg := aws.Config{
		Region:      "auto",
		Credentials: credentials.NewStaticCredentialsProvider(accessKeyId, accessKeySecret, ""),
		HTTPClient:  util.NewSafeHTTPClient(60 * time.Second),
	}

	client := s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(fmt.Sprintf("https://%s.r2.cloudflarestorage.com", accountId))
	})

	c := &R2{
		S3Client:        client,
		TransferManager: transfermanager.New(client),
		Config:          conf,
	}

	clientsMu.Lock()
	defer clientsMu.Unlock()
	if len(clients) >= maxCachedClients {
		clear(clients)
	}
	clients[key] = c
	return c, nil
}
