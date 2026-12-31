// Tests backing up and deleting a state database from an earlier CvkeHarness version.

package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/state"
)

func TestFixForeignStateDB(t *testing.T) {
	now := time.Date(2026, 11, 27, 18, 30, 0, 0, time.UTC)
	write := func(t *testing.T) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "state.db")
		for _, f := range []string{path, path + "-wal"} {
			if err := os.WriteFile(f, []byte("not a v2 database"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return path
	}
	t.Run("backup", func(t *testing.T) {
		path := write(t)
		msg, err := fixForeignStateDB(path, "backup", now)
		if err != nil {
			t.Fatal(err)
		}
		backup := path + ".pre-v2-20261127-183000"
		if !strings.Contains(msg, backup) {
			t.Fatalf("message %q does not name %s", msg, backup)
		}
		for _, f := range []string{backup, backup + "-wal"} {
			if b, err := os.ReadFile(f); err != nil || string(b) != "not a v2 database" {
				t.Fatalf("%s: %q, %v", f, b, err)
			}
		}
		db, err := state.Open(path)
		if err != nil {
			t.Fatalf("fresh database: %v", err)
		}
		_ = db.Close()
	})
	t.Run("delete", func(t *testing.T) {
		path := write(t)
		if _, err := fixForeignStateDB(path, "delete", now); err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{path, path + "-wal"} {
			if _, err := os.Lstat(f); !os.IsNotExist(err) {
				t.Fatalf("%s still exists: %v", f, err)
			}
		}
	})
	t.Run("v2 database is never touched", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "state.db")
		db, err := state.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		_ = db.Close()
		for _, choice := range []string{"backup", "delete"} {
			if _, err := fixForeignStateDB(path, choice, now); err == nil {
				t.Fatalf("%s accepted a v2 database", choice)
			}
			if _, err := os.Lstat(path); err != nil {
				t.Fatalf("v2 database missing after refused %s: %v", choice, err)
			}
		}
	})
}
