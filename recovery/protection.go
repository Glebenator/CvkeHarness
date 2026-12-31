// Collects protected file and directory identities and verifies open handles against them.

package recovery

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/glebenator/cvkeharness/internal/osroot"
	"github.com/glebenator/cvkeharness/internal/safefs"
	"github.com/glebenator/cvkeharness/internal/secrets"
)

type protectedIDs struct {
	dirs, files, containers map[fileKey]string
}

func (e *Engine) protectedIDs() protectedIDs {
	ids := protectedIDs{dirs: map[fileKey]string{}, files: map[fileKey]string{}, containers: map[fileKey]string{}}
	add := func(p string) {
		fi, err := os.Stat(p)
		if err != nil || p == "" {
			return
		}
		key := keyOfInfo(fi)
		if fi.IsDir() {
			ids.dirs[key] = p
		} else {
			ids.files[key] = p
		}
		for dir := filepath.Dir(p); ; dir = filepath.Dir(dir) {
			if di, err := os.Stat(dir); err == nil {
				ids.containers[keyOfInfo(di)] = p
			}
			if dir == filepath.Dir(dir) {
				break
			}
		}
	}
	for _, p := range []string{filepath.Dir(e.assets), e.assets, e.executable, "/proc", "/sys", "/dev", "/boot"} {
		add(p)
	}
	for _, p := range identityFiles {
		add(p)
	}
	for _, entry := range recoveryProtected.List() {
		if !entry.Pattern {
			add(entry.Path)
			continue
		}
		matches, _ := filepath.Glob(entry.Path)
		for i, m := range matches {
			if i == 64 {
				break
			}
			add(m)
		}
	}
	homes := []string{"/root"}
	if home, err := osroot.Home(); err == nil {
		homes = append(homes, home)
	}
	for _, home := range homes {
		for _, c := range credentialComponents {
			add(filepath.Join(append([]string{home}, c...)...))
		}
	}
	for _, s := range e.services {
		add(s.Binary)
		add(s.PIDFile)
	}
	for _, s := range e.sshServices {
		for _, p := range []string{s.Binary, s.SessionBinary, s.PIDFile, s.HostKeyPath, s.AuthorizedKeysPath} {
			add(p)
		}
	}
	for _, h := range e.fleet.Hosts {
		add(h.SSHBinary)
		add(h.IdentityFile)
		add(h.KnownHostsFile)
	}
	return ids
}

func (e *Engine) verifyHandle(ids protectedIDs, parent *safefs.Dir, path string, fp Fingerprint) error {
	if real := handleRealPath(parent); real != "" {
		if err := e.protectedPath(filepath.Join(real, filepath.Base(path))); err != nil {
			return fmt.Errorf("%s opens %s: %w", path, real, err)
		}
	}
	ancestors, err := ancestorIDs(parent)
	if err != nil {
		return err
	}
	for _, key := range ancestors {
		if p, ok := ids.dirs[key]; ok {
			return fmt.Errorf("path is protected: %s lies inside %s", path, p)
		}
	}
	if fp.Exists {
		key := fileKey{fp.Device, fp.Inode}
		if p, ok := ids.files[key]; ok {
			return fmt.Errorf("path is protected: %s is %s", path, p)
		}
	}
	return nil
}

func (e *Engine) verifyEntry(ids protectedIDs, en Entry) error {
	p, err := e.entryParent(en)
	if err != nil {
		return err
	}
	defer p.Close()
	return e.verifyHandle(ids, p, en.Path, en.Before)
}

func (e *Engine) verifySnapshotSource(ids protectedIDs, source *safefs.Dir) error {
	if real := handleRealPath(source); real != "" {
		if err := protectedSnapshotEntry(real); err != nil {
			return err
		}
		key, state := secrets.PathKey(real), secrets.PathKey(filepath.Dir(e.assets))
		if within(key, state) || within(state, key) {
			return fmt.Errorf("snapshot source overlaps protected state/system paths")
		}
	}
	ancestors, err := ancestorIDs(source)
	if err != nil {
		return err
	}
	for i, key := range ancestors {
		if p, ok := ids.dirs[key]; ok {
			return fmt.Errorf("snapshot source lies inside protected %s", p)
		}
		if i == 0 {
			if p, ok := ids.containers[key]; ok {
				return fmt.Errorf("snapshot source contains protected %s", p)
			}
		}
	}
	return nil
}
