package util

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEncodeHash32File_MatchesEncodeHash32Bytes(t *testing.T) {
	sizes := []int{
		0,
		17,
		64 * 1024,
		FileHashThreshold,
		FileHashThreshold + 1024*512,
	}

	dir := t.TempDir()
	for _, sz := range sizes {
		data := make([]byte, sz)
		for i := range data {
			data[i] = byte((i*31 + 7) & 0xff)
		}
		fp := filepath.Join(dir, "sample.bin")
		if err := os.WriteFile(fp, data, 0600); err != nil {
			t.Fatalf("write sample (size=%d): %v", sz, err)
		}

		want := EncodeHash32Bytes(data)
		got, err := EncodeHash32File(fp)
		if err != nil {
			t.Fatalf("EncodeHash32File(size=%d): %v", sz, err)
		}
		if got != want {
			t.Fatalf("size=%d: EncodeHash32File = %q, want %q", sz, got, want)
		}
	}
}
