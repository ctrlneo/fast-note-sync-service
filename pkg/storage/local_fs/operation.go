package local_fs

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/haierkeys/fast-note-sync-service/pkg/fileurl"
	"github.com/haierkeys/fast-note-sync-service/pkg/util"
)

func (p *LocalFS) CheckSave() error {
	savePath, err := p.getSavePath()
	if err != nil {
		return err
	}

	if fileurl.IsExist(savePath) {
		if err := fileurl.CreatePath(savePath, os.ModePerm); err != nil {
			return errors.New("failed to create the save-fileurl directory")
		}
	}
	if fileurl.IsPermission(savePath) {
		return errors.New("no permission to upload the save fileurl directory")
	}
	p.IsCheckSave = true
	return nil
}

func (p *LocalFS) getSavePath() (string, error) {
	return util.SafeJoinAllowEmpty(p.Config.SavePath, p.Config.CustomPath)
}

// SendFile upload file
// SendFile 上传文件
func (p *LocalFS) SendFile(fileKey string, file io.Reader, itype string, modTime time.Time) (string, error) {
	if !p.IsCheckSave {
		if err := p.CheckSave(); err != nil {
			return "", err
		}
	}

	baseDir, err := p.getSavePath()
	if err != nil {
		return "", err
	}
	dstFileKey, err := util.SafeJoin(baseDir, fileKey)
	if err != nil {
		return "", err
	}

	err = os.MkdirAll(filepath.Dir(dstFileKey), 0o755)
	if err != nil {
		return "", err
	}

	out, err := os.Create(dstFileKey)
	if err != nil {
		return "", err
	}
	defer out.Close()

	// file.Seek(0, 0)
	_, err = io.Copy(out, file)
	if err != nil {
		return "", err
	} else {
		if !modTime.IsZero() {
			_ = os.Chtimes(dstFileKey, modTime, modTime)
		}
		return dstFileKey, nil
	}
}

func (p *LocalFS) SendContent(fileKey string, content []byte, modTime time.Time) (string, error) {

	if !p.IsCheckSave {
		if err := p.CheckSave(); err != nil {
			return "", err
		}
	}

	baseDir, err := p.getSavePath()
	if err != nil {
		return "", err
	}
	dstFileKey, err := util.SafeJoin(baseDir, fileKey)
	if err != nil {
		return "", err
	}

	err = os.MkdirAll(filepath.Dir(dstFileKey), 0o755)
	if err != nil {
		return "", err
	}

	out, err := os.Create(dstFileKey)
	if err != nil {
		return "", err
	}
	defer out.Close()

	_, err = io.Copy(out, bytes.NewReader(content))
	if err != nil {
		return "", err
	} else {
		if !modTime.IsZero() {
			_ = os.Chtimes(dstFileKey, modTime, modTime)
		}
		return dstFileKey, nil
	}
}
