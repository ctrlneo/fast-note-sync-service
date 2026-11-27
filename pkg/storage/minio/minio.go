package minio

import (
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/feature/s3/transfermanager"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/haierkeys/fast-note-sync-service/pkg/util"
	"github.com/pkg/errors"
)

func cacheKey(conf *Config) string {
	return conf.AccessKeyID + ":" + conf.AccessKeySecret + ":" + conf.Endpoint + ":" + conf.Region
}

type Config struct {
	BucketName      string `yaml:"bucket-name"`
	Endpoint        string `yaml:"endpoint"`
	Region          string `yaml:"region"`
	AccessKeyID     string `yaml:"access-key-id"`
	AccessKeySecret string `yaml:"access-key-secret"`
	CustomPath      string `yaml:"custom-path"`
}

type MinIO struct {
	S3Client        *s3.Client
	TransferManager *transfermanager.Client
	Config          *Config
}

var (
	clientsMu sync.RWMutex
	clients   = make(map[string]*MinIO)
)

const maxCachedClients = 128

func NewClient(conf *Config) (*MinIO, error) {
	if err := util.ValidateOutboundURL(conf.Endpoint, []string{"http", "https"}); err != nil {
		return nil, errors.Wrap(err, "minio")
	}
	var endpoint = conf.Endpoint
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

	client := s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.UsePathStyle = true
		o.BaseEndpoint = aws.String(endpoint)
	})

	m := &MinIO{
		S3Client:        client,
		TransferManager: transfermanager.New(client),
		Config:          conf,
	}

	clientsMu.Lock()
	defer clientsMu.Unlock()
	if len(clients) >= maxCachedClients {
		clear(clients)
	}
	clients[key] = m
	return m, nil
}
