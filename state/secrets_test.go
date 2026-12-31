// Tests secret masking at persistence boundaries and rejection of writes through read APIs.

package state_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/internal/log"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/state"
)

func TestSecretPersistenceBoundaries(t *testing.T) {
	const runtimeSecret = "runtime-only [opaque] \"literal\""
	const loggerBinary = "logger binary secret phrase"
	var logs, dump bytes.Buffer
	logger := log.New(&logs, nil)
	configured := logger.With("late", runtimeSecret)
	secrets.RegisterLiteral(runtimeSecret)
	secrets.RegisterLiteral(loggerBinary)

	corpus := []struct{ name, payload, secret string }{
		{"PEM", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU\n-----END OPENSSH PRIVATE KEY-----", "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU"},
		{"JSON", `{"api_key":"revealing \"literal\" words","keep":"surrounding data"}`, "revealing"},
		{"YAML", "DB_PASSWORD: 'db''password! 0485' # keep", "password! 0485"},
		{"AWS", "AWS key is AKIA0123456789ABCDEF", "AKIA0123456789ABCDEF"},
		{"GitHub classic", "auth ghp_1234567890abcdefghij1234567890abcdef", "ghp_1234567890abcdefghij1234567890abcdef"},
		{"GitHub fine-grained", "auth github_pat_1234567890abcdefghij1234567890abcdef", "github_pat_1234567890abcdefghij1234567890abcdef"},
		{"GitLab", "auth glpat-1234567890abcdefghij", "glpat-1234567890abcdefghij"},
		{"Slack", "auth xoxb-1234567890-abcdefghij", "xoxb-1234567890-abcdefghij"},
		{"Stripe", "auth sk_live_1234567890abcdefghij1234567890abcdef", "sk_live_1234567890abcdefghij1234567890abcdef"},
		{"GCP", "auth AIza0123456789abcdefghijklmnopqrstuvwxy", "AIza0123456789abcdefghijklmnopqrstuvwxy"},
		{"JWT", "auth eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.ZXhhbXBsZS1zaWduYXR1cmU", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.ZXhhbXBsZS1zaWduYXR1cmU"},
		{"URI", "postgres://db-user:creds%40db@localhost:5432/test", "creds%40db"},
		{"Basic", "Authorization: Basic YWRtaW46YzBycmVjdGhvcnNl", "YWRtaW46YzBycmVjdGhvcnNl"},
		{"Bearer", "Authorization: Bearer opaque.bearer.credential", "opaque.bearer.credential"},
		{"runtime", "found " + runtimeSecret + " in dump", runtimeSecret},
	}
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.db")
	store, err := state.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.Exec(ctx, "CREATE TABLE secret_corpus (payload BLOB)"); err != nil {
		t.Fatal(err)
	}

	for _, item := range corpus {
		if _, err := store.Exec(ctx, "INSERT INTO secret_corpus VALUES (?)", item.payload); err != nil {
			t.Fatal(err)
		}
		if err := store.InTx(ctx, func(tx *state.Tx) error {
			raw, err := json.Marshal(map[string]string{"payload": item.payload})
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, "INSERT INTO secret_corpus VALUES (:payload)", sql.Named("payload", json.RawMessage(raw)))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		logger.WithGroup("details").With("note", item.payload).Info(item.payload,
			slog.Group("nested", slog.String("copy", item.payload)),
			"err", fmt.Errorf("wrapped: %s", item.payload),
			"object", map[string]string{"copy": item.payload})
		if err := secrets.WriteMasked(&dump, []byte(item.payload+"\n")); err != nil {
			t.Fatal(err)
		}
	}
	logger.WithGroup(runtimeSecret).Info("structured attrs", runtimeSecret, true, "output", []byte(loggerBinary),
		"password", 123456789, "normal", 73, "token", map[string]string{"part": "unformatted nested credential"})
	configured.Info("pre-bound attribute")

	wal, err := os.ReadFile(path + "-wal")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(wal, []byte("REDACTED")) {
		t.Error("WAL does not contain a masked fixture")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for boundary, data := range map[string][]byte{"WAL": wal, "database": db, "log": logs.Bytes(), "dump": dump.Bytes()} {
		if !bytes.Contains(data, []byte("REDACTED")) {
			t.Errorf("%s does not contain a masked fixture", boundary)
		}
		for _, item := range corpus {
			encoded, err := json.Marshal(item.secret)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(data, []byte(item.secret)) || bytes.Contains(data, encoded[1:len(encoded)-1]) {
				t.Errorf("%s leaked the %s fixture", boundary, item.name)
			}
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		if !json.Valid([]byte(line)) {
			t.Fatal("masked log record is invalid JSON")
		}
	}
	if !strings.Contains(logs.String(), `"normal":73`) || strings.Contains(logs.String(), "123456789,") ||
		strings.Contains(logs.String(), "unformatted nested credential") || strings.Contains(logs.String(), "bG9nZ2VyIGJpbmFyeSBzZWNyZXQgcGhyYXNl") {
		t.Error("structured logger failed to mask secret attributes or retain numeric metadata")
	}
}

func TestQueryRejectsWrites(t *testing.T) {
	ctx := context.Background()
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.Exec(ctx, "CREATE TABLE secret_corpus (payload TEXT)"); err != nil {
		t.Fatal(err)
	}

	const insert = " -- comment\n /* write */ INSERT INTO secret_corpus VALUES (?) RETURNING payload"
	const cte = "WITH value(payload) AS (SELECT ?) INSERT INTO secret_corpus SELECT payload FROM value RETURNING payload"
	const stacked = "SELECT 1; INSERT INTO secret_corpus VALUES (?) RETURNING payload"
	if _, err := store.Query(ctx, "PRAGMA user_version = 99"); err == nil {
		t.Error("Query accepted a mutating PRAGMA")
	}
	if err := store.QueryRow(ctx, "EXPLAIN PRAGMA user_version(99)").Err(); err == nil {
		t.Error("QueryRow accepted a mutating PRAGMA via EXPLAIN")
	}
	for _, query := range []string{insert, cte, stacked} {
		check := func(q interface {
			Query(context.Context, string, ...any) (*sql.Rows, error)
			QueryRow(context.Context, string, ...any) *state.Row
		}) error {
			if rows, err := q.Query(ctx, query, "password=hunter2"); err == nil {
				rows.Close()
				t.Errorf("Query accepted %q", query)
			}
			var payload string
			if err := q.QueryRow(ctx, query, "password=hunter2").Scan(&payload); err == nil {
				t.Errorf("QueryRow accepted %q", query)
			}
			return nil
		}
		_ = check(store)
		if err := store.InTx(ctx, func(tx *state.Tx) error { return check(tx) }); err != nil {
			t.Fatal(err)
		}
	}

	var count int
	if err := store.QueryRow(ctx, " /* read */ -- comment\n WITH rows AS (SELECT count(*) AS n FROM secret_corpus) SELECT n FROM rows;").Scan(&count); err != nil || count != 0 {
		t.Errorf("read after rejected writes = %d, %v", count, err)
	}
	var version int
	if err := store.QueryRow(ctx, "PRAGMA main.user_version").Scan(&version); err != nil || version != 2 {
		t.Errorf("user_version after rejected writes = %d, %v", version, err)
	}
	var literal string
	if err := store.QueryRow(ctx, "SELECT ? AS [field;name]; /* comment; */", "password=hunter2").Scan(&literal); err != nil || literal != "password=hunter2" {
		t.Errorf("read argument = %q, %v", literal, err)
	}
}
