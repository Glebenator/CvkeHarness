//go:build windows

package safefs

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// Windows has no openat in the standard toolchain, so safefs refuses what it
// cannot resolve safely: every reparse point (symlink, junction, mount point)
// is rejected, every ancestor is held open without FILE_SHARE_DELETE (so it
// cannot be renamed, deleted or replaced while the walk depends on it), and
// UNC/device paths, alternate data streams and reserved device names are
// rejected before anything is opened. ".." is resolved lexically, which is
// exact when no component is a reparse point. Every opened handle's final
// path (GetFinalPathNameByHandle, normalized long form) is checked against
// the deny list too, so an 8.3 short name such as C:\Users\OP\SSH~1 cannot
// stand in for a protected long name.

type fileID struct{ vol, hi, lo uint32 }

func idOf(info *windows.ByHandleFileInformation) fileID {
	return fileID{info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow}
}

func statID(p string) (fileID, bool) {
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return fileID{}, false
	}
	h, err := windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return fileID{}, false
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &info) != nil {
		return fileID{}, false
	}
	return idOf(&info), true
}

type winDir struct {
	handles []windows.Handle
	list    *os.File
}

type dirSys struct{ *winDir }

func (s dirSys) close() error {
	var err error
	if s.list != nil {
		err = s.list.Close()
	}
	for _, h := range s.handles {
		windows.CloseHandle(h)
	}
	s.handles = nil
	return err
}

// readDir lists by path; the directory and its ancestors are pinned by the
// held handles, so the path still names the directory that was checked.
func (s dirSys) readDir(real string, n int) ([]fs.DirEntry, error) {
	if s.list == nil {
		f, err := os.Open(real)
		if err != nil {
			return nil, err
		}
		s.list = f
	}
	return s.list.ReadDir(n)
}

// pinned is an entry held open for attributes only, without FILE_SHARE_DELETE.
type pinned struct {
	h    windows.Handle
	info windows.ByHandleFileInformation
}

func pin(p string) (pinned, error) {
	name, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return pinned{}, fmt.Errorf("%w: %v", ErrInvalidPath, err)
	}
	h, err := windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return pinned{}, &fs.PathError{Op: "open", Path: p, Err: err}
	}
	e := pinned{h: h}
	if err := windows.GetFileInformationByHandle(h, &e.info); err != nil {
		windows.CloseHandle(h)
		return pinned{}, &fs.PathError{Op: "stat", Path: p, Err: err}
	}
	return e, nil
}

// finalPath returns the normalized DOS path of an open handle with the
// \\?\ prefix removed (\\?\UNC\host\share becomes \\host\share).
func finalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	for {
		// Flags 0: FILE_NAME_NORMALIZED | VOLUME_NAME_DOS.
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
		if err != nil {
			return "", err
		}
		if int(n) < len(buf) {
			p := windows.UTF16ToString(buf[:n])
			switch {
			case strings.HasPrefix(p, `\\?\UNC\`):
				p = `\\` + p[len(`\\?\UNC\`):]
			case strings.HasPrefix(p, `\\?\`):
				p = p[len(`\\?\`):]
			}
			return p, nil
		}
		buf = make([]uint16, n)
	}
}

// checkFinal applies the deny list to the handle's final path. Failing to
// read it is a refusal: the long form is the only spelling that is checked
// independently of how the caller spelled the path.
func checkFinal(g *guard, h windows.Handle, real string) error {
	if g.off {
		return nil
	}
	final, err := finalPath(h)
	if err != nil {
		return &fs.PathError{Op: "final path", Path: real, Err: err}
	}
	return g.checkHandle(final, real)
}

func (e pinned) isReparse() bool {
	return e.info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}
func (e pinned) isDir() bool { return e.info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 }

// splitWindows validates p and returns the volume root and its components.
func splitWindows(p string) (string, []string, error) {
	p = filepath.Clean(p)
	vol := filepath.VolumeName(p)
	if len(vol) != 2 || vol[1] != ':' || len(p) < 3 || p[2] != '\\' {
		return "", nil, fmt.Errorf("%w: %q is not a drive-letter path", ErrInvalidPath, p)
	}
	var parts []string
	for _, c := range strings.Split(p[3:], `\`) {
		if c == "" {
			continue
		}
		if err := checkComponent(c); err != nil {
			return "", nil, err
		}
		parts = append(parts, c)
	}
	return vol + `\`, parts, nil
}

var reservedNames = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true, "CONIN$": true, "CONOUT$": true,
}

func checkComponent(c string) error {
	if strings.ContainsAny(c, `:*?"<>|/`) || strings.HasSuffix(c, ".") || strings.HasSuffix(c, " ") {
		return fmt.Errorf("%w: unsafe component %q", ErrInvalidPath, c)
	}
	stem := strings.ToUpper(strings.TrimRight(strings.SplitN(c, ".", 2)[0], " "))
	if reservedNames[stem] || (len(stem) == 4 && (strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT")) && stem[3] >= '0' && stem[3] <= '9') {
		return fmt.Errorf("%w: reserved device name %q", ErrInvalidPath, c)
	}
	return nil
}

func closeAll(hs []windows.Handle) {
	for _, h := range hs {
		windows.CloseHandle(h)
	}
}

// holdParents pins the volume root and every directory before the final
// component, refusing reparse points. On success the caller owns handles.
func holdParents(g *guard, p string) (handles []windows.Handle, final string, err error) {
	root, parts, err := splitWindows(p)
	if err != nil {
		return nil, "", err
	}
	cur := root
	e, err := pin(cur)
	if err != nil {
		return nil, "", err
	}
	handles = append(handles, e.h)
	if len(parts) == 0 {
		return handles, root, nil
	}
	for _, c := range parts[:len(parts)-1] {
		cur = filepath.Join(cur, c)
		e, err := pin(cur)
		if err == nil {
			handles = append(handles, e.h)
			switch {
			case e.isReparse():
				err = fmt.Errorf("%w: %s is a reparse point", ErrSymlink, cur)
			case !e.isDir():
				err = &fs.PathError{Op: "open", Path: cur, Err: windows.ERROR_DIRECTORY}
			default:
				if err = g.checkID(idOf(&e.info), cur); err == nil {
					err = checkFinal(g, e.h, cur)
				}
			}
		}
		if err != nil {
			closeAll(handles)
			return nil, "", err
		}
	}
	return handles, filepath.Join(cur, parts[len(parts)-1]), nil
}

// openRegular opens real for reading while it is pinned, so the object read
// is the one whose attributes were checked.
func openRegular(g *guard, real string) (*File, error) {
	if err := g.checkPath(real); err != nil {
		return nil, err
	}
	e, err := pin(real)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(e.h)
	switch {
	case e.isReparse():
		return nil, fmt.Errorf("%w: %s is a reparse point", ErrSymlink, real)
	case e.isDir():
		return nil, fmt.Errorf("%w: %s is a directory", ErrNotRegular, real)
	case e.info.NumberOfLinks > 1:
		return nil, fmt.Errorf("%w: %s has %d links", ErrHardLink, real, e.info.NumberOfLinks)
	}
	if err := g.checkID(idOf(&e.info), real); err != nil {
		return nil, err
	}
	if err := checkFinal(g, e.h, real); err != nil {
		return nil, err
	}
	name, _ := windows.UTF16PtrFromString(real)
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: real, Err: err}
	}
	var info windows.ByHandleFileInformation
	ft, _ := windows.GetFileType(h)
	if err := windows.GetFileInformationByHandle(h, &info); err != nil || idOf(&info) != idOf(&e.info) || ft != windows.FILE_TYPE_DISK {
		windows.CloseHandle(h)
		if err == nil && ft != windows.FILE_TYPE_DISK {
			return nil, fmt.Errorf("%w: %s is not a disk file", ErrNotRegular, real)
		}
		return nil, fmt.Errorf("%w: %s", ErrChanged, real)
	}
	if err := checkFinal(g, h, real); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return &File{File: os.NewFile(uintptr(h), real), real: real}, nil
}

func openDirPinned(fsys *FS, g *guard, real string, held []windows.Handle) (*Dir, error) {
	if err := g.checkPath(real); err != nil {
		return nil, err
	}
	e, err := pin(real)
	if err == nil {
		switch {
		case e.isReparse():
			err = fmt.Errorf("%w: %s is a reparse point", ErrSymlink, real)
		case !e.isDir():
			err = &fs.PathError{Op: "opendir", Path: real, Err: windows.ERROR_DIRECTORY}
		default:
			if err = g.checkID(idOf(&e.info), real); err == nil {
				err = checkFinal(g, e.h, real)
			}
		}
		if err != nil {
			windows.CloseHandle(e.h)
		}
	}
	if err != nil {
		return nil, err
	}
	return &Dir{real: real, guard: g, fsys: fsys, sys: dirSys{&winDir{handles: append(held, e.h)}}}, nil
}

func lstatPinned(g *guard, real string) (fs.FileInfo, error) {
	if err := g.checkPath(real); err != nil {
		return nil, err
	}
	e, err := pin(real)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(e.h)
	if err := g.checkID(idOf(&e.info), real); err != nil {
		return nil, err
	}
	if err := checkFinal(g, e.h, real); err != nil {
		return nil, err
	}
	return os.Lstat(real)
}

func (fsys *FS) openFile(g *guard, p string) (*File, error) {
	held, real, err := holdParents(g, p)
	if err != nil {
		return nil, err
	}
	defer closeAll(held)
	return openRegular(g, real)
}

func (fsys *FS) openDir(g *guard, p string) (*Dir, error) {
	held, real, err := holdParents(g, p)
	if err != nil {
		return nil, err
	}
	d, err := openDirPinned(fsys, g, real, held)
	if err != nil {
		closeAll(held)
	}
	return d, err
}

func (fsys *FS) lstat(g *guard, p string) (fs.FileInfo, string, error) {
	held, real, err := holdParents(g, p)
	if err != nil {
		return nil, "", err
	}
	defer closeAll(held)
	info, err := lstatPinned(g, real)
	return info, real, err
}

func (d *Dir) openFile(name string) (*File, error) {
	if err := checkComponent(name); err != nil {
		return nil, err
	}
	return openRegular(d.guard, d.ChildPath(name))
}

func (d *Dir) openDir(name string) (*Dir, error) {
	if err := checkComponent(name); err != nil {
		return nil, err
	}
	return openDirPinned(d.fsys, d.guard, d.ChildPath(name), nil)
}

func (d *Dir) lstat(name string) (fs.FileInfo, error) {
	if err := checkComponent(name); err != nil {
		return nil, err
	}
	return lstatPinned(d.guard, d.ChildPath(name))
}
