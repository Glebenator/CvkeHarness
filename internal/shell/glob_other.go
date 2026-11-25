//go:build !unix

package shell

import "os"

func openGlobDir(name string) (*os.File, error) {
	info, err := os.Stat(name)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, os.ErrNotExist
	}
	return os.Open(name)
}
