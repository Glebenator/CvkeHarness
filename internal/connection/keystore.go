// Stores pasted API keys in owner-only files under the user's CvkeHarness keys directory.

package connection

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/osroot"
	"github.com/glebenator/cvkeharness/internal/privfile"
)

const (
	keysDirName = "keys"
	minKeyBytes = 6
)

var errInvalidAPIKey = errors.New("That doesn't look like an API key")

func KeyPath(home, connID string) string {
	if !validConnID(connID) {
		return ""
	}
	return filepath.Join(home, config.DirName, keysDirName, connID)
}

func StoreKey(home, connID, key string) (config.SecretRef, error) {
	if !validConnID(connID) {
		return "", errors.New("Can't save the key: invalid connection ID")
	}
	trimmed := strings.TrimSpace(key)
	if !validAPIKey(trimmed) {
		return "", errInvalidAPIKey
	}
	if strings.TrimSpace(home) == "" {
		return "", errors.New("Can't save the key: home directory is required")
	}
	absHome, err := filepath.Abs(home)
	if err != nil {
		return "", fmt.Errorf("Can't save the key: %s", err.Error())
	}

	cfgDir := filepath.Join(absHome, config.DirName)
	keysDir := filepath.Join(cfgDir, keysDirName)
	keyPath := filepath.Join(keysDir, connID)

	ref, err := fileSecretRef(keyPath)
	if err != nil {
		return "", fmt.Errorf("Can't save the key: %s", err.Error())
	}

	if err := ensurePrivateDir(cfgDir); err != nil {
		return "", formatDirError(cfgDir, err)
	}
	if fi, err := os.Lstat(cfgDir); err == nil && (fi.Mode()&fs.ModeSymlink != 0 || !fi.IsDir()) {
		disp := shortenHome(cfgDir)
		return "", fmt.Errorf("Can't save the key: %s must be a real directory, not a symlink or file. Replace %s with a 0700 directory and try again.", disp, disp)
	}
	if err := ensurePrivateDir(keysDir); err != nil {
		return "", formatDirError(keysDir, err)
	}

	if err := privfile.WriteFile(keyPath, []byte(trimmed)); err != nil {
		return "", formatWriteError(keysDir, err)
	}
	return ref, nil
}

func validConnID(id string) bool {
	if id == "" || id == "." || id == ".." {
		return false
	}
	if strings.ContainsAny(id, `/\`) || !filepath.IsLocal(id) {
		return false
	}
	if strings.ContainsFunc(id, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return false
	}
	return true
}

func validAPIKey(trimmed string) bool {
	if len(trimmed) < minKeyBytes {
		return false
	}
	return !strings.ContainsFunc(trimmed, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	})
}

func fileSecretRef(absPath string) (config.SecretRef, error) {
	slash := filepath.ToSlash(filepath.Clean(absPath))
	if !strings.HasPrefix(slash, "/") {
		slash = "/" + slash
	}
	ref := config.SecretRef("file://" + slash)
	if err := ref.Validate(); err != nil {
		return "", err
	}
	return ref, nil
}

func ensurePrivateDir(dir string) error {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return nil
}

func formatDirError(dir string, err error) error {
	disp := shortenHome(dir)
	var pe *os.PathError
	if errors.As(err, &pe) && pe.Err != nil {
		return fmt.Errorf("Can't save the key: couldn't create %s (%s). Check parent directory permissions and try again.", disp, pe.Err.Error())
	}
	return fmt.Errorf("Can't save the key: couldn't create %s (%s). Check parent directory permissions and try again.", disp, err.Error())
}

func formatWriteError(keysDir string, err error) error {
	disp := shortenHome(keysDir)
	var pe *os.PathError
	if errors.As(err, &pe) && pe.Op == "validate private directory" {
		if runtime.GOOS != "windows" {
			if fi, serr := os.Lstat(keysDir); serr == nil && fi.IsDir() {
				if perm := fi.Mode().Perm(); perm&0o044 != 0 {
					return fmt.Errorf("Can't save the key: %s is readable by other users. Run chmod 700 %s and try again.", disp, disp)
				} else if perm&0o077 != 0 {
					return fmt.Errorf("Can't save the key: %s is accessible by other users. Run chmod 700 %s and try again.", disp, disp)
				} else if perm != 0o700 {
					return fmt.Errorf("Can't save the key: %s does not have mode 0700. Run chmod 700 %s and try again.", disp, disp)
				}
			}
			if pe.Err != nil && strings.Contains(pe.Err.Error(), "extended ACL") {
				return fmt.Errorf("Can't save the key: %s has an extended ACL. Remove extra permissions on %s and try again.", disp, disp)
			}
		}
		reason := err.Error()
		if pe.Err != nil {
			reason = pe.Err.Error()
		}
		return fmt.Errorf("Can't save the key: %s is not a private directory (%s). Fix permissions on %s and try again.", disp, reason, disp)
	}
	if errors.As(err, &pe) && pe.Op == "open private directory" {
		reason := err.Error()
		if pe.Err != nil {
			reason = pe.Err.Error()
		}
		return fmt.Errorf("Can't save the key: %s could not be opened as a private directory (%s). Make sure %s is a real 0700 directory and try again.", disp, reason, disp)
	}
	return fmt.Errorf("Can't save the key: couldn't write to %s (%s).", disp, err.Error())
}

func shortenHome(path string) string {
	home, err := osroot.Home()
	if err != nil {
		return filepath.Clean(path)
	}
	if shortened, ok := shortenUnder(home, path); ok {
		return shortened
	}
	if realHome, err := filepath.EvalSymlinks(home); err == nil && realHome != home {
		if shortened, ok := shortenUnder(realHome, path); ok {
			return shortened
		}
	}
	return filepath.Clean(path)
}

func shortenUnder(home, path string) (string, bool) {
	cleanHome := strings.TrimRight(filepath.Clean(home), `/\`)
	if cleanHome == "" {
		return filepath.Clean(path), false
	}
	cleanPath := filepath.Clean(path)
	if cleanPath == cleanHome {
		return "~", true
	}
	sep := string(filepath.Separator)
	if strings.HasPrefix(cleanPath, cleanHome+sep) {
		return "~" + cleanPath[len(cleanHome):], true
	}
	return cleanPath, false
}
