// Stores pasted API keys in owner-only files under the user's CvkeHarness keys directory.

package connection

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unicode"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/privfile"
	"github.com/glebenator/cvkeharness/internal/safefs"
)

const (
	keysDirName    = "keys"
	displayHome    = "~"
	displayCfgDir  = "~/.cvkeharness"
	displayKeysDir = "~/.cvkeharness/keys"
)

var (
	errInvalidAPIKey = errors.New("That doesn't look like an API key")
	errInvalidConnID = errors.New("Can't save the key: connection ID is not valid. Use lowercase letters, digits, hyphens, or underscores, then try again.")
	connIDPattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
)

func KeyPath(home, connID string) string {
	if !validConnID(connID) {
		return ""
	}
	return filepath.Join(home, config.DirName, keysDirName, connID)
}

func StoreKey(home, connID, key string) (config.SecretRef, error) {
	if !validConnID(connID) {
		return "", errInvalidConnID
	}
	trimmed := strings.TrimSpace(key)
	if !validAPIKey(trimmed) {
		return "", errInvalidAPIKey
	}
	absHome, err := absKeyHome(home)
	if err != nil {
		return "", err
	}

	ref, err := config.WritePrivateFileIn(absHome, []string{config.DirName, keysDirName}, connID, []byte(trimmed))
	if err != nil {
		return "", formatPrivateWriteError(err)
	}

	resolved, err := (&config.Config{}).SecretResolver().Resolve(context.Background(), ref)
	if err != nil || !bytes.Equal([]byte(resolved), []byte(trimmed)) {
		return "", formatVerifyError()
	}
	return ref, nil
}

const maxKeySuffix = 99

func newKeyBase(connID string, now time.Time) string {
	stamp := "-" + now.UTC().Format("20060102-150405")
	if limit := 64 - len(stamp) - len(fmt.Sprintf("-%d", maxKeySuffix)); len(connID) > limit {
		connID = connID[:limit]
	}
	return connID + stamp
}

func StoreNewKey(home, connID, key string, now time.Time) (config.SecretRef, string, error) {
	if !validConnID(connID) {
		return "", "", errInvalidConnID
	}
	trimmed := strings.TrimSpace(key)
	if !validAPIKey(trimmed) {
		return "", "", errInvalidAPIKey
	}
	absHome, err := absKeyHome(home)
	if err != nil {
		return "", "", err
	}
	base := newKeyBase(connID, now)
	for i := 0; i <= maxKeySuffix; i++ {
		name := base
		if i > 0 {
			name = fmt.Sprintf("%s-%d", base, i)
		}
		ref, err := config.CreatePrivateFileIn(absHome, []string{config.DirName, keysDirName}, name, []byte(trimmed))
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", "", formatPrivateWriteError(err)
		}
		resolved, err := (&config.Config{}).SecretResolver().Resolve(context.Background(), ref)
		if err != nil || !bytes.Equal([]byte(resolved), []byte(trimmed)) {
			_ = RemoveKey(absHome, name)
			return "", "", formatVerifyError()
		}
		return ref, name, nil
	}
	return "", "", fmt.Errorf("Can't save the key: %s already holds keys with this name. Remove old key files from %s and try again.", displayKeysDir, displayKeysDir)
}

func RemoveKey(home, name string) error {
	if !validConnID(name) {
		return fmt.Errorf("Can't remove the key: the file name isn't a key file name. Remove it from %s by hand.", displayKeysDir)
	}
	absHome, err := absKeyHome(home)
	if err != nil {
		return errors.New(strings.Replace(err.Error(), "Can't save the key", "Can't remove the key", 1))
	}
	err = config.RemovePrivateFileIn(absHome, []string{config.DirName, keysDirName}, name)
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return fmt.Errorf("Can't remove the key: a file in %s couldn't be removed. Check folder permissions, then remove it by hand.", displayKeysDir)
}

func absKeyHome(home string) (string, error) {
	if strings.TrimSpace(home) == "" {
		return "", errors.New("Can't save the key: home directory is not set. Set HOME and try again.")
	}
	absHome, err := filepath.Abs(home)
	if err != nil {
		return "", errors.New("Can't save the key: couldn't resolve the home directory path. Check HOME and try again.")
	}
	return absHome, nil
}

func validConnID(id string) bool {
	return validConnIDForOS(id, runtime.GOOS)
}

func validConnIDForOS(id, goos string) bool {
	if !connIDPattern.MatchString(id) || !filepath.IsLocal(id) {
		return false
	}
	if goos == "windows" && isWindowsReservedName(id) {
		return false
	}
	return true
}

func isWindowsReservedName(id string) bool {
	switch id {
	case "con", "prn", "aux", "nul":
		return true
	}
	if len(id) == 4 && (strings.HasPrefix(id, "com") || strings.HasPrefix(id, "lpt")) {
		return id[3] >= '1' && id[3] <= '9'
	}
	return false
}

func validAPIKey(trimmed string) bool {
	if strings.ContainsFunc(trimmed, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) {
		return false
	}
	return config.ValidateFileSecretValue(trimmed) == nil
}

func formatPrivateWriteError(err error) error {
	var pwe *config.PrivateWriteError
	if !errors.As(err, &pwe) {
		return formatWriteError(nil, err)
	}
	if pwe.Depth == 0 {
		return formatHomeError(pwe.Err)
	}
	disp := displayCfgDir
	if pwe.Depth >= 2 {
		disp = displayKeysDir
	}
	switch pwe.Op {
	case "create":
		return formatDirCreateError(disp)
	case "open":
		return formatTrustedDirError(disp, pwe.Err)
	case "ref":
		return formatRefError()
	default:
		return formatWriteError(pwe.DirInfo, pwe.Err)
	}
}

func formatHomeError(err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("Can't save the key: %s does not exist. Create the home folder and try again.", displayHome)
	case errors.Is(err, safefs.ErrSymlink):
		return fmt.Errorf("Can't save the key: %s must be a real directory, not a symlink. Replace %s with a real directory and try again.", displayHome, displayHome)
	case errors.Is(err, config.ErrNotDirectory):
		return fmt.Errorf("Can't save the key: %s must be a directory, not a file. Check HOME and try again.", displayHome)
	case errors.Is(err, safefs.ErrChanged):
		return fmt.Errorf("Can't save the key: %s changed while it was being checked. Check folder permissions and try again.", displayHome)
	case errors.Is(err, config.ErrDirWritable):
		return fmt.Errorf("Can't save the key: %s or a parent folder is writable by other users. Fix permissions on %s and its parent folders, then try again.", displayHome, displayHome)
	default:
		return fmt.Errorf("Can't save the key: %s or a parent folder isn't trusted. Check folder ownership and permissions, then try again.", displayHome)
	}
}

func formatDirCreateError(disp string) error {
	return fmt.Errorf("Can't save the key: couldn't create %s. Check parent folder permissions and try again.", disp)
}

func formatTrustedDirError(disp string, err error) error {
	switch {
	case errors.Is(err, safefs.ErrSymlink):
		return fmt.Errorf("Can't save the key: %s must be a real directory, not a symlink. Replace %s with a 0700 directory and try again.", disp, disp)
	case errors.Is(err, config.ErrNotDirectory):
		return fmt.Errorf("Can't save the key: %s must be a directory, not a file. Replace %s with a 0700 directory and try again.", disp, disp)
	case errors.Is(err, safefs.ErrChanged):
		return fmt.Errorf("Can't save the key: %s changed while it was being checked. Check folder permissions and try again.", disp)
	case errors.Is(err, config.ErrDirWritable):
		return fmt.Errorf("Can't save the key: %s is writable by other users. Run chmod 700 %s and try again.", disp, disp)
	case errors.Is(err, config.ErrDirOwner):
		return fmt.Errorf("Can't save the key: %s is owned by another user. Make sure %s is a 0700 directory owned by the current user and try again.", disp, disp)
	default:
		return fmt.Errorf("Can't save the key: couldn't open %s. Run chmod 700 %s and try again.", disp, disp)
	}
}

func formatRefError() error {
	return fmt.Errorf("Can't save the key: couldn't build a reference for %s. Check the home directory path and try again.", displayKeysDir)
}

func formatWriteError(keysInfo fs.FileInfo, err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) && pe.Op == "validate private directory" {
		if runtime.GOOS != "windows" {
			if keysInfo != nil {
				if perm := keysInfo.Mode().Perm(); perm&0o044 != 0 {
					return fmt.Errorf("Can't save the key: %s is readable by other users. Run chmod 700 %s and try again.", displayKeysDir, displayKeysDir)
				} else if perm&0o077 != 0 {
					return fmt.Errorf("Can't save the key: %s is accessible by other users. Run chmod 700 %s and try again.", displayKeysDir, displayKeysDir)
				} else if perm != 0o700 {
					return fmt.Errorf("Can't save the key: %s does not have mode 0700. Run chmod 700 %s and try again.", displayKeysDir, displayKeysDir)
				}
			}
			if errors.Is(err, privfile.ErrExtendedACL) {
				return fmt.Errorf("Can't save the key: %s has an extended ACL. Remove extra permissions on %s and try again.", displayKeysDir, displayKeysDir)
			}
		}
		return fmt.Errorf("Can't save the key: %s is not a private directory. Make sure %s is a 0700 directory owned by the current user and try again.", displayKeysDir, displayKeysDir)
	}
	return fmt.Errorf("Can't save the key: writing to %s failed. Check free disk space and folder permissions, then try again.", displayKeysDir)
}

func formatVerifyError() error {
	return fmt.Errorf("Can't save the key: saved file in %s couldn't be verified. Check folder permissions and try again.", displayKeysDir)
}
