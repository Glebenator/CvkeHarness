//go:build !linux && !darwin && !windows

// Provides unsupported-platform stubs for safefs outside Linux, macOS, and Windows.

package safefs

import "io/fs"

type fileID struct{}

type dirSys struct{}

func statID(string) (fileID, bool) { return fileID{}, false }

func (dirSys) close() error                               { return nil }
func (dirSys) readDir(string, int) ([]fs.DirEntry, error) { return nil, ErrUnsupported }
func (dirSys) stat(string) (fs.FileInfo, error)           { return nil, ErrUnsupported }
func (dirSys) dup(string) (uintptr, error)                { return 0, ErrUnsupported }
func (dirSys) release(uintptr)                            {}

func (*FS) openFile(*guard, string) (*File, error)            { return nil, ErrUnsupported }
func (*FS) openDir(*guard, string) (*Dir, error)              { return nil, ErrUnsupported }
func (*FS) lstat(*guard, string) (fs.FileInfo, string, error) { return nil, "", ErrUnsupported }
func (*Dir) openFile(string) (*File, error)                   { return nil, ErrUnsupported }
func (*Dir) openDir(string) (*Dir, error)                     { return nil, ErrUnsupported }
func (*Dir) lstat(string) (fs.FileInfo, error)                { return nil, ErrUnsupported }
