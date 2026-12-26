// Keeps the auto-mode session's private build cache folder and removes it when the session closes.

package tools

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/glebenator/cvkeharness/internal/osroot"
	"github.com/glebenator/cvkeharness/internal/secrets"
)

type sessionCache struct {
	mu     sync.Mutex
	dir    string
	closed bool
}

func (c *sessionCache) open() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return "", errors.New("the session is closed")
	}
	if info, err := os.Lstat(c.dir); err == nil && info.IsDir() {
		return c.dir, nil
	}
	dir, err := os.MkdirTemp(osroot.TempDir(), "cvkeharness-cache-")
	if err != nil {
		return "", err
	}
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	c.dir = dir
	return dir, nil
}

func (c *sessionCache) close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.dir == "" {
		return nil
	}
	dir := c.dir
	c.dir = ""
	if err := onlyCacheFiles(dir); err != nil {
		return err
	}
	return os.RemoveAll(dir)
}

func onlyCacheFiles(dir string) error {
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if strings.EqualFold(d.Name(), ".git") || secrets.IsCredentialTarget(strings.TrimPrefix(path, dir)) {
			return errors.New("the session cache holds a Git repository or a credential file, so it was kept: " + dir)
		}
		return nil
	})
}
