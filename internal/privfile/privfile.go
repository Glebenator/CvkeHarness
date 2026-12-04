// Writes and reads owner-only files through the platform permission checks.

package privfile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	CreateNew = os.O_WRONLY | os.O_CREATE | os.O_EXCL
	Append    = os.O_WRONLY | os.O_CREATE | os.O_APPEND
)

func WriteFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	var suffix [16]byte
	rand.Read(suffix[:])
	temp := path + "." + hex.EncodeToString(suffix[:])
	file, err := Open(temp, CreateNew)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if err = errors.Join(err, file.Close()); err == nil {
		err = os.Rename(temp, path)
	}
	if err != nil {
		os.Remove(temp)
	}
	return err
}

func ReadFile(path string, limit int) ([]byte, error) {
	file, err := Open(path, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, &os.PathError{Op: "read private file", Path: path, Err: fmt.Errorf("file exceeds the %d byte limit", limit)}
	}
	return data, nil
}
