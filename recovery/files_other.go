//go:build !linux && !darwin

package recovery

import (
	"os"

	"github.com/glebenator/cvkeharness/internal/safefs"
)

// Unsupported platforms must never fall back to path-based writes with weaker
// identity, metadata or locking checks. These stubs also keep shared planning
// and configuration types available to the rest of the application.
func openDirectory(string) (*safefs.Dir, error) { return nil, ErrUnsupportedPlatform }
func parentFor(string) (*safefs.Dir, error)     { return nil, ErrUnsupportedPlatform }
func osFile(*safefs.Dir) *os.File               { return nil }
func dirIdentity(*safefs.Dir) (uint64, uint64, error) {
	return 0, 0, ErrUnsupportedPlatform
}
func readRegular(*safefs.Dir, string, int64) (Fingerprint, []byte, error) {
	return Fingerprint{}, nil, ErrUnsupportedPlatform
}
func lockDirectory(*safefs.Dir) (func(), error)              { return nil, ErrUnsupportedPlatform }
func lockDirectoryEntry(*safefs.Dir, string) (func(), error) { return nil, ErrUnsupportedPlatform }
func writeAt(*safefs.Dir, string, []byte, Fingerprint) error {
	return ErrUnsupportedPlatform
}
func renameAt(*safefs.Dir, string, string) error { return ErrUnsupportedPlatform }
func childPrivateDirectory(*safefs.Dir, string, bool) (*safefs.Dir, error) {
	return nil, ErrUnsupportedPlatform
}
func moveAt(*safefs.Dir, string, *safefs.Dir, string) error { return ErrUnsupportedPlatform }
func removeAt(*safefs.Dir, string) error                    { return ErrUnsupportedPlatform }
func openPrivateDirectory(string) (*safefs.Dir, error)      { return nil, ErrUnsupportedPlatform }
func secureParent(*safefs.Dir) error                        { return ErrUnsupportedPlatform }
func privateRunTemp(string) (string, func(), error)         { return "", nil, ErrUnsupportedPlatform }
func platformMachineID(fixedCommand) ([]byte, error)        { return nil, ErrUnsupportedPlatform }

type fileKey struct{ dev, ino uint64 }

func keyOfInfo(os.FileInfo) fileKey              { return fileKey{} }
func ownerOf(os.FileInfo) (uint32, bool)         { return 0, false }
func ancestorIDs(*safefs.Dir) ([]fileKey, error) { return nil, ErrUnsupportedPlatform }
func handleRealPath(*safefs.Dir) string          { return "" }
