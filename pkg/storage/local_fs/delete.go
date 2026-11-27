package local_fs

import (
	"os"

	"github.com/haierkeys/fast-note-sync-service/pkg/fileurl"
	"github.com/haierkeys/fast-note-sync-service/pkg/util"
)

func (p *LocalFS) Delete(fileKey string) error {
	baseDir, err := p.getSavePath()
	if err != nil {
		return err
	}
	dstFileKey, err := util.SafeJoin(baseDir, fileKey)
	if err != nil {
		return err
	}
	if fileurl.IsExist(dstFileKey) {
		return os.Remove(dstFileKey)
	}
	return nil
}
