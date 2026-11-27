package webdav

import (
	"sync"

	"github.com/haierkeys/fast-note-sync-service/pkg/util"
	"github.com/studio-b12/gowebdav"
)

// Config 结构体用于存储 WebDAV 连接信息。
type Config struct {
	Endpoint   string `yaml:"endpoint"`
	User       string `yaml:"user"`
	Password   string `yaml:"password"`
	CustomPath string `yaml:"custom-path"`
}

// WebDAV 结构体表示 WebDAV 客户端。
type WebDAV struct {
	Client *gowebdav.Client
	Config *Config
}

var (
	clientsMu sync.RWMutex
	clients   = make(map[string]*WebDAV)
)

const maxCachedClients = 128

// NewClient 创建一个新的 WebDAV 客户端实例。
func NewClient(conf *Config) (*WebDAV, error) {
	if err := util.ValidateOutboundURL(conf.Endpoint, []string{"http", "https"}); err != nil {
		return nil, err
	}
	var endpoint = conf.Endpoint
	var user = conf.User
	var customPath = conf.CustomPath
	key := endpoint + "|" + user + "|" + conf.Password + "|" + customPath

	clientsMu.RLock()
	if existing, ok := clients[key]; ok {
		clientsMu.RUnlock()
		return existing, nil
	}
	clientsMu.RUnlock()

	c := gowebdav.NewClient(endpoint, user, conf.Password)
	c.SetTransport(util.NewSafeHTTPTransport())
	_ = c.Connect()

	w := &WebDAV{
		Client: c,
		Config: conf,
	}

	clientsMu.Lock()
	defer clientsMu.Unlock()
	if len(clients) >= maxCachedClients {
		clear(clients)
	}
	clients[key] = w
	return w, nil
}
