package authority

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const keyFile = "authority.key"

// staleKeyTempAge is far longer than publishKey holds its temp file, so a
// concurrent publisher's in-flight temp file is never removed.
const staleKeyTempAge = time.Minute

const (
	createKey   = os.O_WRONLY | os.O_CREATE | os.O_EXCL
	appendAudit = os.O_WRONLY | os.O_CREATE | os.O_APPEND
)

func loadOrCreateKey(path string) ([32]byte, error) {
	key, err := loadKey(path)
	if errors.Is(err, os.ErrNotExist) {
		if err := publishKey(path); err != nil && !errors.Is(err, os.ErrExist) {
			return key, err
		}
		key, err = loadKey(path)
	}
	if err == nil {
		removeStaleKeyTemps(path)
	}
	return key, err
}

// removeStaleKeyTemps deletes key temp files left by a process that crashed
// between creating and linking one. Failures are ignored: a leftover file is
// owner-only and is never read as the key.
func removeStaleKeyTemps(path string) {
	dir, prefix := filepath.Dir(path), filepath.Base(path)+"."
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		suffix, ok := strings.CutPrefix(entry.Name(), prefix)
		if !ok || len(suffix) != 32 || strings.Trim(suffix, "0123456789abcdef") != "" || !entry.Type().IsRegular() {
			continue
		}
		if info, err := entry.Info(); err == nil && time.Since(info.ModTime()) > staleKeyTempAge {
			os.Remove(filepath.Join(dir, entry.Name()))
		}
	}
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
