// Keeps the auto-mode session's private build cache folder and removes it when the session closes.

package tools

import (
	"errors"
	"fmt"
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
	err := onlyCacheFiles(dir)
	if err == nil {
		err = os.RemoveAll(dir)
	}
	if err != nil {
		return fmt.Errorf("the session cache folder %s was kept: %w", dir, err)
	}
	return nil
}

func onlyCacheFiles(dir string) error {
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if strings.EqualFold(d.Name(), ".git") || secrets.IsCredentialTarget(strings.TrimPrefix(path, dir)) {
			return errors.New("it holds a Git repository or a credential file")
		}
		return nil
	})
}
