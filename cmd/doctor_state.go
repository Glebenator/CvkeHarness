// Offers to back up or delete a state database that an earlier CvkeHarness version created.

package cmd

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/doctor"
	"github.com/glebenator/cvkeharness/state"
	"github.com/spf13/cobra"
)

func hasForeignStateDB(report DoctorReport) bool {
	for _, c := range report.Checks {
		if c.ID == doctor.ForeignStateDBCheckID {
			return true
		}
	}
	return false
}

func offerForeignStateFix(cmd *cobra.Command, choice string) (bool, error) {
	dir, err := config.Dir()
	if err != nil {
		return false, err
	}
	path := filepath.Join(dir, "state.db")
	out := cmd.OutOrStdout()
	switch choice {
	case "backup", "delete":
	case "":
		if !isTerminal(cmd.InOrStdin()) || !isTerminal(out) {
			return false, nil
		}
		in := bufio.NewReader(cmd.InOrStdin())
		fmt.Fprintf(out, "\n%s was created by an earlier CvkeHarness version; v2 needs a fresh one.\n", path)
		fmt.Fprintln(out, "  b  Back it up: rename it next to the original (recommended)")
		fmt.Fprintln(out, "  d  Delete it permanently")
		fmt.Fprintln(out, "  s  Skip and leave it alone")
		fmt.Fprint(out, "Choice [b/d/s]: ")
		line, _ := in.ReadString('\n')
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "b", "backup":
			choice = "backup"
		case "d", "delete":
			fmt.Fprint(out, "This cannot be undone. Type delete to confirm: ")
			confirm, _ := in.ReadString('\n')
			if strings.TrimSpace(confirm) != "delete" {
				fmt.Fprintln(out, "Left unchanged.")
				return false, nil
			}
			choice = "delete"
		default:
			fmt.Fprintln(out, "Left unchanged.")
			return false, nil
		}
	default:
		return false, fmt.Errorf("--old-state must be backup or delete, not %q", choice)
	}
	msg, err := fixForeignStateDB(path, choice, time.Now())
	if err != nil {
		return false, err
	}
	fmt.Fprintln(out, msg)
	return true, nil
}

func fixForeignStateDB(path, choice string, now time.Time) (string, error) {
	v2, err := state.HeaderIsV2(path)
	if err != nil {
		return "", err
	}
	if v2 {
		return "", errors.New("state.db is a v2 database; nothing was changed")
	}
	files := []string{path}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(path + suffix); err == nil {
			files = append(files, path+suffix)
		}
	}
	if choice == "delete" {
		for _, f := range files {
			if err := os.Remove(f); err != nil {
				return "", fmt.Errorf("delete %s: %w", f, err)
			}
		}
		return fmt.Sprintf("Deleted %s. The next command creates a fresh v2 database.", path), nil
	}
	backup := path + ".pre-v2-" + now.Format("20060102-150405")
	for _, f := range files {
		target := backup + strings.TrimPrefix(f, path)
		if _, err := os.Lstat(target); err == nil {
			return "", fmt.Errorf("backup target %s already exists", target)
		}
		if err := os.Rename(f, target); err != nil {
			return "", fmt.Errorf("rename %s: %w", f, err)
		}
	}
	return fmt.Sprintf("Renamed it to %s. The next command creates a fresh v2 database.", backup), nil
}
