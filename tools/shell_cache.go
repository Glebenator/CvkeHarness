// Keeps the auto-mode session's private build cache folder and removes it when the session closes.

package tools

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/glebenator/cvkeharness/internal/osroot"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/shell"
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
	return dir, addUVMarkers(dir)
}

func addUVMarkers(cache string) error {
	for _, marker := range shell.UVMarkers(cache) {
		if err := os.MkdirAll(filepath.Dir(marker), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(marker, nil, 0o600); err != nil {
			return err
		}
	}
	return nil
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
	markers := shell.UVMarkers(dir)
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := strings.TrimPrefix(path, dir)
		if d.Type().IsRegular() && (d.Name() == secrets.PublicCertificates || slices.Contains(markers, path) && emptyFile(d)) {
			return nil
		}
		if strings.EqualFold(d.Name(), ".git") || secrets.IsCredentialTarget(name) {
			return errors.New("it holds a Git repository or a credential file")
		}
		return nil
	})
}

func emptyFile(d fs.DirEntry) bool {
	info, err := d.Info()
	return err == nil && info.Size() == 0
}
