package authority

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
)

const keyFile = "authority.key"

const (
	createKey   = os.O_WRONLY | os.O_CREATE | os.O_EXCL
	appendAudit = os.O_WRONLY | os.O_CREATE | os.O_APPEND
)

func loadOrCreateKey(path string) ([32]byte, error) {
	key, err := loadKey(path)
	if !errors.Is(err, os.ErrNotExist) {
		return key, err
	}
	if err := publishKey(path); err != nil && !errors.Is(err, os.ErrExist) {
		return key, err
	}
	return loadKey(path)
}

func loadKey(path string) ([32]byte, error) {
	var key [32]byte
	file, err := openPrivate(path, os.O_RDONLY)
	if err != nil {
		return key, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, int64(len(key)+1)))
	if err != nil {
		return key, err
	}
	if len(data) != len(key) {
		return key, errors.New("grant key must contain exactly 32 bytes")
	}
	copy(key[:], data)
	return key, nil
}

func publishKey(path string) error {
	var key [32]byte
	rand.Read(key[:])
	var suffix [16]byte
	rand.Read(suffix[:])
	temp := path + "." + hex.EncodeToString(suffix[:])
	file, err := openPrivate(temp, createKey)
	if err != nil {
		return err
	}
	defer os.Remove(temp)
	_, err = file.Write(key[:])
	if err == nil {
		err = file.Sync()
	}
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	// Publish the O_EXCL-created file only once all bytes are written.
	// A concurrent process publishing its own key wins without overwrite.
	return os.Link(temp, path)
}
