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
	"strings"

	"github.com/glebenator/cvkeharness/internal/safefs"
)

const (
	CreateNew = os.O_WRONLY | os.O_CREATE | os.O_EXCL
	Append    = os.O_WRONLY | os.O_CREATE | os.O_APPEND
)

var ErrExtendedACL = errors.New("expected a private file without an extended ACL")

func WriteFile(path string, data []byte) error {
	dir, base := filepath.Split(path)
	if base == "" || base == "." || base == ".." {
		return &os.PathError{Op: "write private file", Path: path, Err: errors.New("path must name a file")}
	}
	if err := checkFileName(base); err != nil {
		return &os.PathError{Op: "write private file", Path: path, Err: err}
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
	return writeInParent(parent, base, data)
}

func writeInParent(parent *parentDir, base string, data []byte) error {
	var suffix [16]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	temp := base + "." + hex.EncodeToString(suffix[:])
	file, err := parent.create(temp)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if err != nil {
		return errors.Join(err, parent.discard(file, temp))
	}
	return parent.publish(file, temp, base)
}

func createInParent(parent *parentDir, name string, data []byte) error {
	file, err := parent.create(name)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if err == nil {
		err = file.Sync()
	}
	if err != nil {
		return errors.Join(err, parent.discard(file, name))
	}
	if err := file.Close(); err != nil {
		return errors.Join(err, parent.remove(name))
	}
	return nil
}

func checkWin32Name(name string) error {
	if strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") {
		return errors.New("file name must not end in a dot or space")
	}
	if strings.ContainsFunc(name, func(r rune) bool { return r < 0x20 || strings.ContainsRune(`:*?"<>|\/`, r) }) {
		return errors.New(`file name must not contain control characters or any of : * ? " < > | \ /`)
	}
	return nil
}

func checkEntryName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) || strings.ContainsRune(name, 0) || !filepath.IsLocal(name) {
		return errors.New("file name must be a single path element")
	}
	return checkFileName(name)
}

func entryPath(dir *safefs.Dir, name string) string {
	if dir == nil || dir.RealPath() == "" {
		return name
	}
	return filepath.Join(dir.RealPath(), name)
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
