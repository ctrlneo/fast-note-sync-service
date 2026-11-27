package aws_s3

import (
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/feature/s3/transfermanager"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/haierkeys/fast-note-sync-service/pkg/util"
)

func cacheKey(conf *Config) string {
	return conf.AccessKeyID + ":" + conf.AccessKeySecret + ":" + conf.Region
}

type Config struct {
	Region          string `yaml:"region"`
	BucketName      string `yaml:"bucket-name"`
	AccessKeyID     string `yaml:"access-key-id"`
	AccessKeySecret string `yaml:"access-key-secret"`
	CustomPath      string `yaml:"custom-path"`
}

type S3 struct {
	S3Client        *s3.Client
	TransferManager *transfermanager.Client
	Config          *Config
}

var (
	clientsMu sync.RWMutex
	clients   = make(map[string]*S3)
)

const maxCachedClients = 128

func NewClient(conf *Config) (*S3, error) {
	var region = conf.Region
	var accessKeyId = conf.AccessKeyID
	var accessKeySecret = conf.AccessKeySecret

	key := cacheKey(conf)
	clientsMu.RLock()
	if existing, ok := clients[key]; ok {
		clientsMu.RUnlock()
		return existing, nil
	}
	clientsMu.RUnlock()

	cfg := aws.Config{
		Region:      region,
		Credentials: credentials.NewStaticCredentialsProvider(accessKeyId, accessKeySecret, ""),
		HTTPClient:  util.NewSafeHTTPClient(60 * time.Second),
	}

	client := s3.NewFromConfig(cfg, func(o *s3.Options) {})

	c := &S3{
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
