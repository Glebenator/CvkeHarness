// Establishes, persists, and verifies the local executor identity from host, machine ID, and UID.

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

type identityRecord struct {
	Host    string `json:"host"`
	Machine string `json:"machine"`
	UID     int    `json:"uid"`
}

func (r identityRecord) target() string {
	return sum(fmt.Appendf(nil, "%s\x00%s\x00%d", r.Host, r.Machine, r.UID))
}

const identityFile = "identity"

var readMachineID = func(run fixedCommand) ([]byte, error) {
	if machine, _ := os.ReadFile("/etc/machine-id"); len(strings.TrimSpace(string(machine))) != 0 {
		return machine, nil
	}
	return platformMachineID(run)
}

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
