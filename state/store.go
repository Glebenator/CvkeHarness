package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/glebenator/cvkeharness/internal/secrets"

	_ "modernc.org/sqlite" // pure-Go driver, keeps CGO_ENABLED=0 builds
)

// maskText is the masking function applied by maskArg. It is a variable
// only so tests can prove every write path reaches the hook.
var maskText = secrets.Mask

// Store is a handle to the state database. It is safe for concurrent use.
type Store struct {
	db   *sql.DB
	path string
}

// Open creates or opens the state database at path.
func Open(path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("state: database path is empty")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("state: resolve path: %w", err)
	}
	dir := filepath.Dir(abs)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("state: create directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("state: secure directory: %w", err)
	}
	f, err := os.OpenFile(abs, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("state: create database: %w", err)
	}
	if err := errors.Join(f.Chmod(0o600), f.Close()); err != nil {
		return nil, fmt.Errorf("state: secure database: %w", err)
	}

	db, err := sql.Open("sqlite", dsn(abs))
	if err != nil {
		return nil, fmt.Errorf("state: open database: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := db.ExecContext(ctx, `PRAGMA journal_mode=WAL`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("state: enable WAL: %w", err)
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		domain  TEXT PRIMARY KEY,
		version INTEGER NOT NULL
	)`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("state: create schema_migrations: %w", err)
	}
	for _, sidecar := range []string{abs + "-wal", abs + "-shm"} {
		if err := os.Chmod(sidecar, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
			_ = db.Close()
			return nil, fmt.Errorf("state: secure %s: %w", filepath.Base(sidecar), err)
		}
	}
	return &Store{db: db, path: abs}, nil
}

// dsn builds a file: URI whose pragmas apply to every pooled connection.
// Transactions take the writer lock at BEGIN (_txlock=immediate) so a
// read-then-CAS transaction cannot fail late with SQLITE_BUSY_SNAPSHOT.
func dsn(abs string) string {
	p := filepath.ToSlash(abs)
	// A drive-letter path must become file:///C:/...; without the leading
	// slash SQLite would parse the drive as a URI authority.
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "foreign_keys(1)")
	q.Set("_txlock", "immediate")
	return (&url.URL{Scheme: "file", Path: p, RawQuery: q.Encode()}).String()
}

// Path returns the absolute database path.
func (s *Store) Path() string { return s.path }

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Exec runs a write statement. String and []byte arguments are masked.
func (s *Store) Exec(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return s.db.ExecContext(ctx, query, maskArgs(args)...)
}

// Query runs a read statement.
func (s *Store) Query(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	if !isReadQuery(query) {
		return nil, errReadQuery
	}
	return s.db.QueryContext(ctx, query, args...)
}

// QueryRow runs a read statement expected to return at most one row.
func (s *Store) QueryRow(ctx context.Context, query string, args ...any) *Row {
	if !isReadQuery(query) {
		return &Row{err: errReadQuery}
	}
	return &Row{row: s.db.QueryRowContext(ctx, query, args...)}
}

// Tx is a transaction whose writes go through the same masking hook.
type Tx struct{ tx *sql.Tx }

// Exec runs a write statement inside the transaction. String and []byte
// arguments are masked.
func (t *Tx) Exec(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return t.tx.ExecContext(ctx, query, maskArgs(args)...)
}

// Query runs a read statement inside the transaction.
func (t *Tx) Query(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	if !isReadQuery(query) {
		return nil, errReadQuery
	}
	return t.tx.QueryContext(ctx, query, args...)
}

// QueryRow runs a single-row read inside the transaction.
func (t *Tx) QueryRow(ctx context.Context, query string, args ...any) *Row {
	if !isReadQuery(query) {
		return &Row{err: errReadQuery}
	}
	return &Row{row: t.tx.QueryRowContext(ctx, query, args...)}
}

// InTx runs fn in an immediate transaction, committing when fn returns nil
// and rolling back otherwise.
func (s *Store) InTx(ctx context.Context, fn func(*Tx) error) (err error) {
	sqlTx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("state: begin: %w", err)
	}
	defer func() {
		if err != nil {
			_ = sqlTx.Rollback()
		}
	}()
	if err = fn(&Tx{tx: sqlTx}); err != nil {
		return err
	}
	if err = sqlTx.Commit(); err != nil {
		return fmt.Errorf("state: commit: %w", err)
	}
	return nil
}

// maskArgs applies the write-path hook to every bound argument.
func maskArgs(args []any) []any {
	if len(args) == 0 {
		return args
	}
	out := make([]any, len(args))
	for i, arg := range args {
		out[i] = maskArg(arg)
	}
	return out
}

// maskArg is the single write-path masking hook (plan 2.4). Every value
// written through Store.Exec or Tx.Exec passes through it. Text must be
// bound as string, []byte or json.RawMessage (optionally wrapped in
// sql.NamedArg) to be masked; other types are stored as-is.
func maskArg(arg any) any {
	switch v := arg.(type) {
	case string:
		return maskText(v)
	case []byte:
		if v == nil {
			return v
		}
		return []byte(maskText(string(v)))
	case json.RawMessage:
		if v == nil {
			return []byte(nil)
		}
		return []byte(maskText(string(v)))
	case sql.NamedArg:
		v.Value = maskArg(v.Value)
		return v
	default:
		return arg
	}
}
