package service

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/haierkeys/fast-note-sync-service/pkg/safego"
	"go.uber.org/zap"
)

// CloudflareService provides Cloudflare Tunnel service
// CloudflareService 提供 Cloudflare Tunnel 隧道服务
type CloudflareService interface {
	Start(ctx context.Context, token string, logEnabled bool) error
	Stop(ctx context.Context) error
	TunnelURL() string
	// DownloadBinary downloads the cloudflared binary and returns the path or a detailed error
	// DownloadBinary 下载 cloudflared 二进制文件，返回路径或包含手动下载建议的详细错误
	DownloadBinary() (string, error)
	// IsBinaryExist checks if the cloudflared binary exists on the disk
	// IsBinaryExist 检查本地是否存在 cloudflared 隧道二进制程序
	IsBinaryExist() bool
}

type cloudflareService struct {
	logger     zap.Logger
	token      string
	logEnabled bool
	url        string
	ctx        context.Context
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	cmd        *exec.Cmd
}

// NewCloudflareService creates a new Cloudflare service
// NewCloudflareService 创建一个新的 Cloudflare 服务
func NewCloudflareService(logger *zap.Logger) CloudflareService {
	return &cloudflareService{
		logger: *logger,
	}
}

// Start starts the Cloudflare tunnel
// Start 启动 Cloudflare 隧道
func (s *cloudflareService) Start(ctx context.Context, token string, logEnabled bool) error {
	if token == "" {
		return fmt.Errorf("cloudflare tunnel token is required")
	}
	s.token = token
	s.logEnabled = logEnabled

	s.ctx, s.cancel = context.WithCancel(ctx)

	s.logger.Info("Starting Cloudflare Tunnel service...")

	// Ensure binary exists locally (automatic download is disabled)
	// 仅检查本地二进制是否存在（已禁用自动下载）
	binPath := s.binaryPath()
	if _, err := os.Stat(binPath); err != nil {
		return fmt.Errorf("cloudflared binary not found at %s (automatic download is disabled; please install cloudflared manually)", binPath)
	}

	s.wg.Add(1)
	safego.Go(&s.logger, func() {
		defer s.wg.Done()
		if err := s.runTunnelProcess(s.ctx, binPath, token); err != nil {
			s.logger.Error("Cloudflare Tunnel process failed", zap.Error(err))
		}
	})

	return nil
}

// DownloadBinary is disabled in this self-hosted fork to prevent unverified external binary downloads.
// DownloadBinary 在独立维护分支中已禁用，避免从外网拉取未经校验的可执行文件。
func (s *cloudflareService) DownloadBinary() (string, error) {
	s.logger.Warn("CloudflareService.DownloadBinary blocked: automatic cloudflared download is disabled")
	return "", fmt.Errorf("automatic cloudflared binary download is disabled; please install cloudflared manually")
}

// runTunnelProcess runs external process
// runTunnelProcess 运行外部进程
func (s *cloudflareService) runTunnelProcess(ctx context.Context, binPath, token string) error {
	var writers []io.Writer
	writers = append(writers, os.Stdout)

	var errWriters []io.Writer
	errWriters = append(errWriters, os.Stderr)

	if s.logEnabled {
		// Ensure system log directory exists
		// 确保统一日志目录存在
		logDir := "storage/logs"
		if err := os.MkdirAll(logDir, 0755); err != nil {
			return fmt.Errorf("failed to create log directory: %w", err)
		}
		logPath := filepath.Join(logDir, "cloudflared_tunnel.log")

		logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			return fmt.Errorf("failed to open cloudflared log file: %w", err)
		}
		defer logFile.Close()

		writers = append(writers, logFile)
		errWriters = append(errWriters, logFile)
		s.logger.Info("Cloudflare Tunnel logging enabled", zap.String("logPath", logPath))
	}

	// Using context.WithCancel ensures child processes are killed when the main context is cancelled
	// 使用 context.WithCancel 可以确保主 Context 取消时，子进程也被杀死
	s.cmd = exec.CommandContext(ctx, binPath, "tunnel", "--no-autoupdate", "run", "--token", token)

	s.cmd.Stdout = io.MultiWriter(writers...)
	s.cmd.Stderr = io.MultiWriter(errWriters...)

	s.logger.Info("Lauching cloudflared process...")
	if err := s.cmd.Start(); err != nil {
		return err
	}

	// Wait for process completion
	// 等待进程结束
	if err := s.cmd.Wait(); err != nil && ctx.Err() == nil {
		return fmt.Errorf("cloudflared exited unexpectedly: %w", err)
	}

	return nil
}

// Stop stops the Cloudflare tunnel
// Stop 停止 Cloudflare 隧道
func (s *cloudflareService) Stop(ctx context.Context) error {
	s.logger.Info("Shutting down Cloudflare Tunnel service...")
	if s.cancel != nil {
		s.cancel()
	}

	done := make(chan struct{})
	safego.Go(&s.logger, func() {
		s.wg.Wait()
		close(done)
	})

	select {
	case <-done:
		s.logger.Info("Cloudflare Tunnel process terminated")
	case <-ctx.Done():
		s.logger.Warn("Cloudflare Tunnel shutdown timed out")
	}

	return nil
}

// TunnelURL returns the current tunnel URL
// TunnelURL 返回当前隧道 URL
func (s *cloudflareService) TunnelURL() string {
	return s.url
}

func (s *cloudflareService) binaryPath() string {
	storageDir := "storage/cloudflared_tunnel"
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	fileName := fmt.Sprintf("cloudflared-%s-%s%s", runtime.GOOS, runtime.GOARCH, ext)
	return filepath.Join(storageDir, fileName)
}

// IsBinaryExist checks if the cloudflared binary exists on the disk
// IsBinaryExist 检查本地是否存在 cloudflared 隧道二进制程序
func (s *cloudflareService) IsBinaryExist() bool {
	_, err := os.Stat(s.binaryPath())
	return err == nil
}
