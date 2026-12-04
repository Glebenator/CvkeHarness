// Writes and reads owner-only files through the platform permission checks.

package privfile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
)

const (
	CreateNew = os.O_WRONLY | os.O_CREATE | os.O_EXCL
	Append    = os.O_WRONLY | os.O_CREATE | os.O_APPEND
)

func WriteFile(path string, data []byte) error {
	dir, base := filepath.Split(path)
	if base == "" || base == "." || base == ".." {
		return &os.PathError{Op: "write private file", Path: path, Err: errors.New("path must name a file")}
	}
	dir = filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	parent, err := openParent(dir)
	if err != nil {
		return err
	}
	defer parent.close()
	var suffix [16]byte
	rand.Read(suffix[:])
	temp := base + "." + hex.EncodeToString(suffix[:])
	file, err := parent.create(temp)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if err == nil {
		err = parent.rename(file, temp, base)
	}
	if err != nil {
		err = errors.Join(err, parent.remove(file, temp))
	}
	return errors.Join(err, file.Close())
}

func ReadFile(path string, limit int) ([]byte, error) {
	file, err := Open(path, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	capped := int64(limit)
	if capped < math.MaxInt64 {
		capped++
	}
	data, err := io.ReadAll(io.LimitReader(file, capped))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, &os.PathError{Op: "read private file", Path: path, Err: fmt.Errorf("file exceeds the %d byte limit", limit)}
	}
	return data, nil
}
