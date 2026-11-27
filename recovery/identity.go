package recovery

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/glebenator/cvkeharness/internal/safefs"
)

// The executor identity binds every plan to one machine and principal:
// sha256(hostname, machine ID, effective UID). The machine ID comes from
// /etc/machine-id or a platform probe (macOS ioreg). A probe is a
// subprocess and can fail for reasons unrelated to the operations already
// in the journal, so the engine records the identity it last established
// in <state dir>/recovery/identity (0600) and uses it as follows:
//
//   - When the probe succeeds, that identity is used and recorded.
//   - When the probe fails, the recorded identity is used if its hostname
//     and effective UID still match. Inspecting, listing, reconciling and
//     restoring operations already in the journal (file, service, SSH,
//     snapshot and fleet recovery, and the SSH watchdog) work as before.
//     Everything that starts new forward work (every prepare and apply, a
//     snapshot resume that would finish forward work, SSH confirmation and
//     fleet dispatch) requires a fresh probe and is refused with the
//     probe's error.
//   - With no usable record, New fails as it always has.

// identityRecord is the persisted identity inputs.
type identityRecord struct {
	Host    string `json:"host"`
	Machine string `json:"machine"`
	UID     int    `json:"uid"`
}

func (r identityRecord) target() string {
	return sum(fmt.Appendf(nil, "%s\x00%s\x00%d", r.Host, r.Machine, r.UID))
}

const identityFile = "identity"

// readMachineID reads the machine ID; tests substitute it.
var readMachineID = func(run fixedCommand) ([]byte, error) {
	if machine, _ := os.ReadFile("/etc/machine-id"); len(strings.TrimSpace(string(machine))) != 0 {
		return machine, nil
	}
	return platformMachineID(run)
}

// establishIdentity sets e.target (and e.identityErr when only the recorded
// identity is available). root is the open private recovery directory.
func (e *Engine) establishIdentity(root *safefs.Dir) error {
	host, err := os.Hostname()
	if err != nil {
		return err
	}
	current := identityRecord{Host: host, UID: os.Geteuid()}
	machine, probeErr := readMachineID(e.command("", 0))
	if probeErr == nil {
		current.Machine = strings.TrimSpace(string(machine))
		if current.Machine == "" {
			probeErr = errors.New("cannot establish local machine identity")
		}
	}
	if probeErr == nil {
		recorded, err := readIdentity(root)
		if err != nil || recorded != current {
			if err = refreshIdentity(root, current); err != nil {
				return err
			}
		}
		e.target = current.target()
		return nil
	}
	recorded, err := readIdentity(root)
	if err != nil {
		return errors.Join(probeErr, fmt.Errorf("no recorded executor identity to fall back to: %w", err))
	}
	if recorded.Host != current.Host || recorded.UID != current.UID || recorded.Machine == "" {
		return errors.Join(probeErr, errors.New("recorded executor identity belongs to a different host name or principal"))
	}
	e.target = recorded.target()
	e.identityErr = probeErr
	return nil
}

// fresh refuses forward work while only the recorded identity is known.
func (e *Engine) fresh() error {
	if e.identityErr != nil {
		return fmt.Errorf("executor identity probe failed (%w); new preparation and application need a fresh identity, while inspection, reconciliation and recovery of journaled operations remain available", e.identityErr)
	}
	return nil
}

func readIdentity(root *safefs.Dir) (identityRecord, error) {
	var r identityRecord
	f, b, err := readRegular(root, identityFile, 4096)
	if err != nil {
		return r, err
	}
	if !f.Exists {
		return r, os.ErrNotExist
	}
	if f.Mode != 0600 || f.UID != uint32(os.Geteuid()) {
		return r, errors.New("recorded executor identity is not private")
	}
	if err = json.Unmarshal(b, &r); err != nil {
		return r, err
	}
	return r, nil
}

func refreshIdentity(root *safefs.Dir, current identityRecord) error {
	unlock, err := lockDirectoryEntry(root, "identity.lock")
	if err != nil {
		return fmt.Errorf("lock executor identity: %w", err)
	}
	defer unlock()
	if recorded, err := readIdentity(root); err == nil && recorded == current {
		return nil
	}
	if err := removeAt(root, identityFile); err != nil && !isNotExist(err) {
		return fmt.Errorf("retire previous executor identity: %w", err)
	}
	if err := writeIdentity(root, current); err != nil {
		return fmt.Errorf("record executor identity: %w", err)
	}
	return nil
}

// writeIdentity replaces the record atomically relative to root.
func writeIdentity(root *safefs.Dir, r identityRecord) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	tmp := identityFile + ".new"
	if err = removeAt(root, tmp); err != nil && !isNotExist(err) {
		return err
	}
	if err = writeAt(root, tmp, b, Fingerprint{}); err != nil {
		return err
	}
	return renameAt(root, tmp, identityFile)
}

// privateRoot creates (if needed) and opens <state dir>/recovery: the state
// directory is opened through the descriptor walk and must be executor
// owned and not group/other-writable; the recovery directory is created and
// verified relative to it.
func (e *Engine) privateRoot() (*safefs.Dir, error) {
	base, err := openDirectory(filepath.Dir(e.assets))
	if err != nil {
		return nil, err
	}
	defer base.Close()
	if err = secureParent(base); err != nil {
		return nil, err
	}
	return childPrivateDirectory(base, filepath.Base(e.assets), true)
}
