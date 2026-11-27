package service

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"time"

	"github.com/haierkeys/fast-note-sync-service/internal/config"
	"github.com/haierkeys/fast-note-sync-service/internal/dao"
	"github.com/haierkeys/fast-note-sync-service/internal/dto"
	"github.com/haierkeys/fast-note-sync-service/pkg/code"
	"github.com/haierkeys/fast-note-sync-service/pkg/util"
	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/shirou/gopsutil/v4/process"
	"go.uber.org/zap"
)

// AdminGCResult holds memory statistics before and after a manual GC run.
type AdminGCResult struct {
	Duration    time.Duration
	AllocBefore uint64
	AllocAfter  uint64
	Released    int64
}

// AdminService encapsulates administrative operational logic (DB validation, host metrics,
// manual GC, and release binary download/extraction) so HTTP handlers stay thin and
// decoupled from internal/dao and OS-level details.
type AdminService interface {
	ValidateUserDatabaseConfig(ctx context.Context, params *dto.AdminUserDatabaseConfig) error
	CollectSystemInfo(startTime time.Time) dto.AdminSystemInfo
	RunManualGC() AdminGCResult
	PrepareUpgradeBinary(ctx context.Context, tempPath, versionRaw string, useGitHub bool) (string, error)
}

type adminService struct {
	logger *zap.Logger
}

// NewAdminService creates an AdminService instance.
func NewAdminService(logger *zap.Logger) AdminService {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &adminService{logger: logger}
}

// ValidateUserDatabaseConfig verifies user database connectivity and permissions.
func (s *adminService) ValidateUserDatabaseConfig(ctx context.Context, params *dto.AdminUserDatabaseConfig) error {
	if params == nil {
		return code.ErrorInvalidParams.WithDetails("database config is required")
	}
	if params.Type == "mysql" || params.Type == "postgres" {
		if err := util.ValidateNotCloudMetadataHost(params.Host); err != nil {
			return code.ErrorInvalidParams.WithDetails("Invalid database host: " + err.Error())
		}
	}

	enableQueue := params.Type == "sqlite"
	autoMigrate := true
	dbCfg := config.DatabaseConfig{
		Type:                params.Type,
		Path:                params.Path,
		UserName:            params.UserName,
		Password:            params.Password,
		Host:                params.Host,
		Port:                params.Port,
		Name:                params.Name,
		SSLMode:             params.SSLMode,
		Schema:              params.Schema,
		AutoMigrate:         &autoMigrate,
		MaxIdleConns:        &params.MaxIdleConns,
		MaxOpenConns:        &params.MaxOpenConns,
		ConnMaxLifetime:     params.ConnMaxLifetime,
		ConnMaxIdleTime:     params.ConnMaxIdleTime,
		EnableWriteQueue:    &enableQueue,
		MaxWriteConcurrency: params.MaxWriteConcurrency,
		Charset:             params.Charset,
		ParseTime:           params.ParseTime,
	}

	// Apply hardcoded default rules for MySQL during validation
	// 在测试连接时也应用 MySQL 的硬编码默认规则
	if params.Type == "mysql" {
		dbCfg.Charset = "utf8mb4"
		dbCfg.ParseTime = true
	}

	db, err := dao.NewEngine(dbCfg, s.logger)
	if err != nil {
		s.logger.Warn("Database connection test failed", zap.Error(err))
		return code.Failed.WithDetails("Connection failed: " + err.Error())
	}

	sqlDB, err := db.DB()
	if err != nil {
		return code.Failed.WithDetails("Failed to get DB instance: " + err.Error())
	}
	defer sqlDB.Close()

	if err := sqlDB.PingContext(ctx); err != nil {
		s.logger.Warn("Database ping failed", zap.Error(err))
		return code.Failed.WithDetails("Ping failed: " + err.Error())
	}

	// For MySQL, verify CREATE DATABASE privilege
	// 针对 MySQL，验证是否具有创建数据库的权限
	if params.Type == "mysql" {
		tempDBName := fmt.Sprintf("fn_perm_check_%d", time.Now().Unix())
		if err := db.WithContext(ctx).Exec(fmt.Sprintf("CREATE DATABASE %s", tempDBName)).Error; err != nil {
			s.logger.Warn("MySQL CREATE DATABASE permission test failed", zap.Error(err))
			return code.Failed.WithDetails("Missing CREATE DATABASE permission: " + err.Error())
		}
		_ = db.WithContext(ctx).Exec(fmt.Sprintf("DROP DATABASE %s", tempDBName))
	}

	return nil
}

// CollectSystemInfo gathers Go runtime, CPU, memory, host, and current process statistics.
func (s *adminService) CollectSystemInfo(startTime time.Time) dto.AdminSystemInfo {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	cpuInfoList, _ := cpu.Info()
	cpuModel := ""
	if len(cpuInfoList) > 0 {
		cpuModel = cpuInfoList[0].ModelName
	}
	physCores, _ := cpu.Counts(false)
	logicCores, _ := cpu.Counts(true)
	cpuPercents, _ := cpu.Percent(time.Second, true)
	loadStat, _ := load.Avg()

	vMem, _ := mem.VirtualMemory()
	swapMem, _ := mem.SwapMemory()
	hInfo, _ := host.Info()

	p, _ := process.NewProcess(int32(os.Getpid()))
	var pName string
	var pPPid int32
	var pCPU float64
	var pMem float32
	if p != nil {
		pName, _ = p.Name()
		pPPid, _ = p.Ppid()
		pCPU, _ = p.CPUPercent()
		pMem, _ = p.MemoryPercent()
	}

	var loadInfo *dto.AdminLoadInfo
	if loadStat != nil {
		loadInfo = &dto.AdminLoadInfo{
			Load1:  loadStat.Load1,
			Load5:  loadStat.Load5,
			Load15: loadStat.Load15,
		}
	}

	var memInfo dto.AdminMemoryInfo
	if vMem != nil {
		memInfo.Total = vMem.Total
		memInfo.Available = vMem.Available
		memInfo.Used = vMem.Used
		memInfo.UsedPercent = vMem.UsedPercent
	}
	if swapMem != nil {
		memInfo.SwapTotal = swapMem.Total
		memInfo.SwapUsed = swapMem.Used
		memInfo.SwapUsedPercent = swapMem.UsedPercent
	}

	now := time.Now()
	_, tzOffset := now.Zone()
	var hostInfo dto.AdminHostInfo
	if hInfo != nil {
		hostInfo.Hostname = hInfo.Hostname
		hostInfo.OS = hInfo.OS
		hostInfo.Platform = hInfo.Platform
		hostInfo.Arch = hInfo.KernelArch
		hostInfo.KernelVersion = hInfo.KernelVersion
		hostInfo.Uptime = hInfo.Uptime
	}
	hostInfo.OSPretty = util.GetOSPrettyName()
	hostInfo.CurrentTime = now
	hostInfo.TimeZone = now.Location().String()
	hostInfo.TimeZoneOffset = tzOffset

	procInfo := dto.AdminProcessInfo{
		PPID:          pPPid,
		Name:          pName,
		CPUPercent:    pCPU,
		MemoryPercent: pMem,
	}
	if p != nil {
		procInfo.PID = p.Pid
	}

	return dto.AdminSystemInfo{
		StartTime: startTime,
		Uptime:    time.Since(startTime).Seconds(),
		RuntimeStatus: dto.AdminRuntimeInfo{
			NumGoroutine: runtime.NumGoroutine(),
			MemAlloc:     m.Alloc,
			MemTotal:     m.TotalAlloc,
			MemSys:       m.Sys,
			HeapSys:      m.HeapSys,
			HeapIdle:     m.HeapIdle,
			HeapInuse:    m.HeapInuse,
			HeapReleased: m.HeapReleased,
			StackSys:     m.StackSys,
			MSpanSys:     m.MSpanSys,
			MCacheSys:    m.MCacheSys,
			BuckHashSys:  m.BuckHashSys,
			GCSys:        m.GCSys,
			OtherSys:     m.OtherSys,
			NextGC:       m.NextGC,
			NumGC:        m.NumGC,
		},
		CPU: dto.AdminCPUInfo{
			ModelName:     cpuModel,
			PhysicalCores: physCores,
			LogicalCores:  logicCores,
			Percent:       cpuPercents,
			LoadAvg:       loadInfo,
		},
		Memory:  memInfo,
		Host:    hostInfo,
		Process: procInfo,
	}
}

// RunManualGC runs Go garbage collection and releases unused memory back to the OS.
func (s *adminService) RunManualGC() AdminGCResult {
	var mBefore, mAfter runtime.MemStats
	runtime.ReadMemStats(&mBefore)

	startTime := time.Now()
	runtime.GC()
	debug.FreeOSMemory()
	duration := time.Since(startTime)

	runtime.ReadMemStats(&mAfter)
	released := int64(mBefore.Alloc) - int64(mAfter.Alloc)

	s.logger.Info("Manual GC completed",
		zap.Duration("duration", duration),
		zap.Uint64("allocBefore", mBefore.Alloc),
		zap.Uint64("allocAfter", mAfter.Alloc),
		zap.Int64("released", released),
	)

	return AdminGCResult{
		Duration:    duration,
		AllocBefore: mBefore.Alloc,
		AllocAfter:  mAfter.Alloc,
		Released:    released,
	}
}

// PrepareUpgradeBinary downloads the release tarball for versionRaw and extracts the server binary.
func (s *adminService) PrepareUpgradeBinary(ctx context.Context, tempPath, versionRaw string, useGitHub bool) (string, error) {
	goos := runtime.GOOS
	goarch := runtime.GOARCH

	fileName := fmt.Sprintf("fast-note-sync-service-%s-%s-%s.tar.gz", versionRaw, goos, goarch)
	var downloadURL string
	if useGitHub {
		downloadURL = fmt.Sprintf("https://github.com/haierkeys/fast-note-sync-service/releases/download/%s/%s", versionRaw, fileName)
	} else {
		downloadURL = fmt.Sprintf("https://cnb.cool/haierkeys/fast-note-sync-service/-/releases/download/%s/%s", versionRaw, fileName)
	}

	s.logger.Info("Starting upgrade download", zap.String("url", downloadURL), zap.String("version", versionRaw))

	tempDir := filepath.Join(tempPath, "upgrade")
	_ = os.RemoveAll(tempDir)
	if err := os.MkdirAll(tempDir, 0755); err != nil {
		return "", fmt.Errorf("failed to create temp directory: %w", err)
	}

	tarPath := filepath.Join(tempDir, fileName)
	if err := downloadUpgradeFile(ctx, downloadURL, tarPath); err != nil {
		s.logger.Error("Upgrade download failed", zap.String("url", downloadURL), zap.Error(err))
		return "", fmt.Errorf("download failed: %w", err)
	}

	binaryName := "fast-note-sync-service"
	if goos == "windows" {
		binaryName += ".exe"
	}
	extractedBinaryPath := filepath.Join(tempDir, binaryName)
	if err := extractUpgradeBinary(tarPath, tempDir, binaryName); err != nil {
		s.logger.Error("Upgrade extract failed", zap.Error(err))
		return "", fmt.Errorf("extract failed: %w", err)
	}

	return extractedBinaryPath, nil
}

func downloadUpgradeFile(ctx context.Context, url string, dest string) error {
	client := &http.Client{
		Timeout: 3 * time.Minute,
		Transport: &http.Transport{
			TLSHandshakeTimeout:   30 * time.Second,
			ResponseHeaderTimeout: 60 * time.Second,
			IdleConnTimeout:       90 * time.Second,
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("create request failed: %w", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("bad status: %s", resp.Status)
	}

	out, err := os.Create(dest)
	if err != nil {
		return fmt.Errorf("create file failed: %w", err)
	}
	defer out.Close()

	if _, err := io.Copy(out, resp.Body); err != nil {
		return fmt.Errorf("save file failed: %w", err)
	}
	return nil
}

func extractUpgradeBinary(tarPath string, destDir string, binaryName string) error {
	f, err := os.Open(tarPath)
	if err != nil {
		return err
	}
	defer f.Close()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}

		// Only extract regular files matching the expected binary basename
		if header.Typeflag != tar.TypeReg && header.Typeflag != tar.TypeRegA {
			continue
		}
		if filepath.Base(header.Name) != binaryName {
			continue
		}

		target := filepath.Join(destDir, binaryName)
		mode := os.FileMode(header.Mode)&0755 | 0700
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, tr); err != nil {
			out.Close()
			return err
		}
		if err := out.Close(); err != nil {
			return err
		}
		return nil
	}

	return fmt.Errorf("binary %s not found in archive", binaryName)
}
