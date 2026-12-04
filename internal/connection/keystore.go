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
	"unicode"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/osroot"
	"github.com/glebenator/cvkeharness/internal/privfile"
	"github.com/glebenator/cvkeharness/internal/safefs"
)

const (
	keysDirName = "keys"
	minKeyBytes = 6
)

var (
	errInvalidAPIKey = errors.New("That doesn't look like an API key")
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
		return "", errors.New("Can't save the key: connection ID is not valid. Use lowercase letters, digits, hyphens, or underscores, then try again.")
	}
	trimmed := strings.TrimSpace(key)
	if !validAPIKey(trimmed) {
		return "", errInvalidAPIKey
	}
	if strings.TrimSpace(home) == "" {
		return "", errors.New("Can't save the key: home directory is not set. Set HOME and try again.")
	}
	absHome, err := filepath.Abs(home)
	if err != nil {
		return "", errors.New("Can't save the key: couldn't resolve the home directory path. Check HOME and try again.")
	}

	cfgDir := filepath.Join(absHome, config.DirName)
	keysDir := filepath.Join(cfgDir, keysDirName)

	ref, err := writeVerifiedKey(absHome, cfgDir, keysDir, connID, trimmed)
	if err != nil {
		return "", err
	}

	resolved, err := (&config.Config{}).SecretResolver().Resolve(context.Background(), ref)
	if err != nil || !bytes.Equal([]byte(resolved), []byte(trimmed)) {
		return "", formatVerifyError(keysDir)
	}
	return ref, nil
}

func writeVerifiedKey(absHome, cfgDir, keysDir, connID, trimmed string) (config.SecretRef, error) {
	homeTD, err := config.OpenTrustedDir(absHome)
	if err != nil {
		return "", formatHomeError(absHome, err)
	}
	defer homeTD.Close()

	cfgTD, err := openOrCreateTrustedDir(homeTD, config.DirName, cfgDir)
	if err != nil {
		return "", err
	}
	defer cfgTD.Close()

	keysTD, err := openOrCreateTrustedDir(cfgTD, keysDirName, keysDir)
	if err != nil {
		return "", err
	}
	defer keysTD.Close()

	ref, err := fileSecretRef(keysTD.ChildPath(connID))
	if err != nil {
		return "", formatRefError(keysDir)
	}

	if err := privfile.WriteFileIn(keysTD.Dir, connID, []byte(trimmed)); err != nil {
		return "", formatWriteError(keysDir, keysTD.Info(), err)
	}
	return ref, nil
}

func openOrCreateTrustedDir(parent *config.TrustedDir, name, displayDir string) (*config.TrustedDir, error) {
	child, err := parent.OpenChildDir(name)
	if errors.Is(err, fs.ErrNotExist) {
		if mkErr := privfile.MkdirIn(parent.Dir, name); mkErr != nil && !errors.Is(mkErr, fs.ErrExist) {
			return nil, formatDirCreateError(displayDir)
		}
		child, err = parent.OpenChildDir(name)
	}
	if err != nil {
		return nil, formatTrustedDirError(displayDir, err)
	}
	return child, nil
}

func validConnID(id string) bool {
	return connIDPattern.MatchString(id)
}

func validAPIKey(trimmed string) bool {
	if len(trimmed) < minKeyBytes || len(trimmed) > config.MaxSecretFileBytes {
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

func formatHomeError(home string, err error) error {
	disp := shortenHome(home)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("Can't save the key: %s does not exist. Create the home folder and try again.", disp)
	case errors.Is(err, safefs.ErrSymlink):
		return fmt.Errorf("Can't save the key: %s must be a real directory, not a symlink. Replace %s with a real directory and try again.", disp, disp)
	case errors.Is(err, config.ErrNotDirectory):
		return fmt.Errorf("Can't save the key: %s must be a directory, not a file. Check HOME and try again.", disp)
	case errors.Is(err, safefs.ErrChanged):
		return fmt.Errorf("Can't save the key: %s changed while it was being checked. Check folder permissions and try again.", disp)
	case errors.Is(err, config.ErrDirWritable):
		return fmt.Errorf("Can't save the key: %s or a parent folder is writable by other users. Fix permissions on %s and its parent folders, then try again.", disp, disp)
	default:
		return fmt.Errorf("Can't save the key: %s or a parent folder isn't trusted. Check folder ownership and permissions, then try again.", disp)
	}
}

func formatDirCreateError(dir string) error {
	disp := shortenHome(dir)
	return fmt.Errorf("Can't save the key: couldn't create %s. Check parent folder permissions and try again.", disp)
}

func formatTrustedDirError(dir string, err error) error {
	disp := shortenHome(dir)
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
		return fmt.Errorf("Can't save the key: couldn't open %s. Make sure %s is a real 0700 directory and try again.", disp, disp)
	}
}

func formatRefError(keysDir string) error {
	disp := shortenHome(keysDir)
	return fmt.Errorf("Can't save the key: couldn't build a reference for %s. Check the home directory path and try again.", disp)
}

func formatWriteError(keysDir string, keysInfo fs.FileInfo, err error) error {
	disp := shortenHome(keysDir)
	var pe *os.PathError
	if errors.As(err, &pe) && pe.Op == "validate private directory" {
		if runtime.GOOS != "windows" {
			if keysInfo != nil {
				if perm := keysInfo.Mode().Perm(); perm&0o044 != 0 {
					return fmt.Errorf("Can't save the key: %s is readable by other users. Run chmod 700 %s and try again.", disp, disp)
				} else if perm&0o077 != 0 {
					return fmt.Errorf("Can't save the key: %s is accessible by other users. Run chmod 700 %s and try again.", disp, disp)
				} else if perm != 0o700 {
					return fmt.Errorf("Can't save the key: %s does not have mode 0700. Run chmod 700 %s and try again.", disp, disp)
				}
			}
			if errors.Is(err, privfile.ErrExtendedACL) {
				return fmt.Errorf("Can't save the key: %s has an extended ACL. Remove extra permissions on %s and try again.", disp, disp)
			}
		}
		return fmt.Errorf("Can't save the key: %s is not a private directory. Make sure %s is a 0700 directory owned by the current user and try again.", disp, disp)
	}
	return fmt.Errorf("Can't save the key: writing to %s failed. Check free disk space and folder permissions, then try again.", disp)
}

func formatVerifyError(keysDir string) error {
	disp := shortenHome(keysDir)
	return fmt.Errorf("Can't save the key: saved file in %s couldn't be verified. Check folder permissions and try again.", disp)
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
