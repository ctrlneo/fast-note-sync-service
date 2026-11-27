package aliyun_oss

import (
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss"
	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss/credentials"
	"github.com/haierkeys/fast-note-sync-service/pkg/util"
)

func cacheKey(conf *Config) string {
	return conf.AccessKeyID + ":" + conf.AccessKeySecret + ":" + conf.Endpoint + ":" + conf.Region
}

type Config struct {
	Endpoint        string `yaml:"endpoint"`
	Region          string `yaml:"region"`
	BucketName      string `yaml:"bucket-name"`
	AccessKeyID     string `yaml:"access-key-id"`
	AccessKeySecret string `yaml:"access-key-secret"`
	CustomPath      string `yaml:"custom-path"`
}

type OSS struct {
	Client *oss.Client
	Config *Config
}

var (
	clientsMu sync.RWMutex
	clients   = make(map[string]*OSS)
)

const maxCachedClients = 128

func NewClient(conf *Config) (*OSS, error) {
	if conf.Endpoint != "" {
		if err := util.ValidateOutboundURL(conf.Endpoint, []string{"http", "https"}); err != nil {
			return nil, err
		}
	}

	key := cacheKey(conf)
	clientsMu.RLock()
	if existing, ok := clients[key]; ok {
		clientsMu.RUnlock()
		return existing, nil
	}
	clientsMu.RUnlock()

	region := conf.Region
	if region == "" && conf.Endpoint != "" {
		region = extractRegionFromEndpoint(conf.Endpoint)
	}

	cfg := oss.LoadDefaultConfig().
		WithCredentialsProvider(credentials.NewStaticCredentialsProvider(conf.AccessKeyID, conf.AccessKeySecret)).
		WithRegion(region).
		WithHttpClient(util.NewSafeHTTPClient(60 * time.Second))

	if conf.Endpoint != "" {
		cfg.WithEndpoint(conf.Endpoint)
	}

	ossClient := oss.NewClient(cfg)

	c := &OSS{
		Client: ossClient,
		Config: conf,
	}

	clientsMu.Lock()
	defer clientsMu.Unlock()
	if len(clients) >= maxCachedClients {
		clear(clients)
	}
	clients[key] = c
	return c, nil
}

func extractRegionFromEndpoint(endpoint string) string {
	// Pattern to match region in standard OSS endpoints
	// oss-cn-hangzhou.aliyuncs.com -> cn-hangzhou
	// oss-cn-hangzhou-internal.aliyuncs.com -> cn-hangzhou
	re := regexp.MustCompile(`oss-([a-z0-9-]+)(?:-internal)?\.aliyuncs\.com`)
	matches := re.FindStringSubmatch(endpoint)
	if len(matches) > 1 {
		return matches[1]
	}

	// Try to handle format like cn-hangzhou.oss.aliyuncs.com
	if strings.Contains(endpoint, ".oss.aliyuncs.com") {
		parts := strings.Split(endpoint, ".")
		if len(parts) > 0 {
			return parts[0]
		}
	}

	return ""
}
