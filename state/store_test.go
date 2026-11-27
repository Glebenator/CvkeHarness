// Tests database initialization, migration behavior, and masking on writes.

package state

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func openTemp(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "nested", "state.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestOpenSecuresDatabaseFiles(t *testing.T) {
	s := openTemp(t)
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not enforced on Windows")
	}
	for path, want := range map[string]os.FileMode{filepath.Dir(s.Path()): 0o700, s.Path(): 0o600} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s mode = %o, want %o", path, got, want)
		}
	}
}

func TestOpenMarksDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	for range 2 {
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		for name, want := range map[string]int{"application_id": stateApplicationID, "user_version": stateUserVersion} {
			var got int
			if err := s.db.QueryRow("PRAGMA " + name).Scan(&got); err != nil || got != want {
				t.Errorf("%s = %d, %v, want %d", name, got, err, want)
			}
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOpenRefusesForeignDatabase(t *testing.T) {
	for _, tc := range []struct {
		name string
		sql  string
	}{
		{"SQLite with tables", "CREATE TABLE conversations (id INTEGER PRIMARY KEY)"},
		{"SQLite without tables", "VACUUM"},
		{"wrong schema version", fmt.Sprintf("PRAGMA application_id = %d; PRAGMA user_version = 1", stateApplicationID)},
		{"not SQLite", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.db")
			if tc.sql != "" {
				db, err := sql.Open("sqlite", dsn(path))
				if err != nil {
					t.Fatal(err)
				}
				_, execErr := db.Exec(tc.sql)
				if err := errors.Join(execErr, db.Close()); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(path, []byte("this is a plain text file"), 0o600); err != nil {
				t.Fatal(err)
			}

			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			s, err := Open(path)
			if s != nil {
				_ = s.Close()
			}
			if !errors.Is(err, errForeignDatabase) {
				t.Fatalf("Open = %v, want %v", err, errForeignDatabase)
			}
			var foreign *ForeignDatabaseError
			if !errors.As(err, &foreign) || !strings.Contains(err.Error(), "mv "+shellQuote(foreign.Path)+" "+shellQuote(foreign.Path+".pre-v2")) {
				t.Fatalf("Open error lacks the exact recovery command: %v", err)
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Fatal("Open changed the rejected file")
			}
		})
	}
}

func TestOpenRejectsEmptyPath(t *testing.T) {
	if _, err := Open("  "); err == nil {
		t.Fatal("Open accepted an empty path")
	}
}

func notesMigration(steps ...Step) Migration {
	return Migration{Domain: "notes", Steps: steps}
}

var (
	createNotes = SQL(`CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL)`)
	addNotesTag = SQL(`ALTER TABLE notes ADD COLUMN tag TEXT`)
)

func schemaVersion(t *testing.T, s *Store, domain string) int {
	t.Helper()
	var v int
	err := s.QueryRow(context.Background(), `SELECT version FROM schema_migrations WHERE domain = ?`, domain).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestMigrateAppliesStepsOnceAndAppends(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	if err := s.Migrate(ctx, notesMigration(createNotes)); err != nil {
		t.Fatalf("first migrate: %v", err)
	}
	if err := s.Migrate(ctx, notesMigration(createNotes)); err != nil {
		t.Fatalf("idempotent migrate: %v", err)
	}
	if got := schemaVersion(t, s, "notes"); got != 1 {
		t.Fatalf("version = %d, want 1", got)
	}

	path := s.Path()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Migrate(ctx, notesMigration(createNotes, addNotesTag)); err != nil {
		t.Fatalf("append migrate: %v", err)
	}
	if got := schemaVersion(t, s, "notes"); got != 2 {
		t.Fatalf("version = %d, want 2", got)
	}
	if _, err := s.Exec(ctx, `INSERT INTO notes (body, tag) VALUES (?, ?)`, "b", "t"); err != nil {
		t.Fatalf("insert after migration: %v", err)
	}

	if err := s.Migrate(ctx, notesMigration(createNotes)); err == nil {
		t.Fatal("older migration set accepted a newer schema")
	}
}

func TestMigrateDomainsAreIndependent(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	if err := s.Migrate(ctx, notesMigration(createNotes)); err != nil {
		t.Fatal(err)
	}
	other := Migration{Domain: "other", Steps: []Step{SQL(`CREATE TABLE other_items (id INTEGER PRIMARY KEY)`)}}
	if err := s.Migrate(ctx, other); err != nil {
		t.Fatal(err)
	}
	if schemaVersion(t, s, "notes") != 1 || schemaVersion(t, s, "other") != 1 {
		t.Fatal("domain versions interfere")
	}
}

func TestMigrateFailedStepRollsBack(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	bad := notesMigration(createNotes, SQL(`THIS IS NOT SQL`))
	if err := s.Migrate(ctx, bad); err == nil {
		t.Fatal("broken step succeeded")
	}
	if got := schemaVersion(t, s, "notes"); got != 0 {
		t.Fatalf("version = %d after failed migration, want 0", got)
	}
	if _, err := s.Exec(ctx, `INSERT INTO notes (body) VALUES ('x')`); err == nil {
		t.Fatal("table from the rolled-back step exists")
	}
}

func TestMigrateRejectsInvalidDomainAndNilStep(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	if err := s.Migrate(ctx, Migration{Domain: "Bad Domain", Steps: []Step{createNotes}}); err == nil {
		t.Fatal("invalid domain accepted")
	}
	if err := s.Migrate(ctx, notesMigration(nil)); err == nil {
		t.Fatal("nil step accepted")
	}
}

func TestEveryWritePathIsMasked(t *testing.T) {
	orig := maskText
	maskText = func(s string) string { return strings.ReplaceAll(s, "hunter2", "[MASKED]") }
	t.Cleanup(func() { maskText = orig })

	ctx := context.Background()
	s := openTemp(t)
	if err := s.Migrate(ctx, notesMigration(createNotes)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Exec(ctx, `INSERT INTO notes (body) VALUES (?)`, "pw=hunter2"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Exec(ctx, `INSERT INTO notes (body) VALUES (:b)`, sql.Named("b", []byte("bytes hunter2"))); err != nil {
		t.Fatal(err)
	}
	err := s.InTx(ctx, func(tx *Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO notes (body) VALUES (?)`, json.RawMessage(`{"token":"hunter2"}`))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := s.Query(ctx, `SELECT body FROM notes ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var bodies []string
	for rows.Next() {
		var body string
		if err := rows.Scan(&body); err != nil {
			t.Fatal(err)
		}
		bodies = append(bodies, body)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 3 {
		t.Fatalf("got %d rows, want 3", len(bodies))
	}
	for _, body := range bodies {
		if strings.Contains(body, "hunter2") || !strings.Contains(body, "[MASKED]") {
			t.Errorf("unmasked value persisted: %q", body)
		}
	}
}

func TestInTxRollsBackOnError(t *testing.T) {
	ctx := context.Background()
	s := openTemp(t)
	if err := s.Migrate(ctx, notesMigration(createNotes)); err != nil {
		t.Fatal(err)
	}
	sentinel := errors.New("abort")
	err := s.InTx(ctx, func(tx *Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO notes (body) VALUES (?)`, "x"); err != nil {
			return err
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("InTx err = %v, want sentinel", err)
	}
	var n int
	if err := s.QueryRow(ctx, `SELECT COUNT(*) FROM notes`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("rolled-back insert persisted (%d rows)", n)
	}
}
