package state

import (
	"database/sql"
	"errors"
	"strings"
)

var errReadQuery = errors.New("state: Query and QueryRow require one read statement")

// Row holds the result of QueryRow. Scan and Err report a rejected query
// the same way they report a database error.
type Row struct {
	row *sql.Row
	err error
}

func (r *Row) Scan(dest ...any) error {
	if err := r.Err(); err != nil {
		return err
	}
	return r.row.Scan(dest...)
}

func (r *Row) Err() error {
	if r.err != nil {
		return r.err
	}
	return r.row.Err()
}

// The driver accepts multiple statements, and WITH can introduce a write.
// Check the whole statement before passing unmasked read arguments to SQLite.
func isReadQuery(query string) bool {
	tokens := sqlTokens(query)
	first := strings.ToUpper(tokens.next())
	if first == "EXPLAIN" {
		first = strings.ToUpper(tokens.next())
		if first == "QUERY" {
			if !strings.EqualFold(tokens.next(), "PLAN") {
				return false
			}
			first = strings.ToUpper(tokens.next())
		}
		// EXPLAIN may still apply a PRAGMA during preparation.
		if first != "PRAGMA" {
			return first != "" && singleStatement(&tokens)
		}
	}
	switch first {
	case "SELECT":
	case "WITH":
		if !selectCTE(&tokens) {
			return false
		}
	case "PRAGMA":
		if !readPragma(&tokens) {
			return false
		}
	default:
		return false
	}
	return singleStatement(&tokens)
}

func singleStatement(tokens *sqlTokens) bool {
	for {
		switch tokens.next() {
		case "":
			return true
		case ";":
			return tokens.next() == ""
		}
	}
}

func selectCTE(tokens *sqlTokens) bool {
	depth := 0
	for {
		switch strings.ToUpper(tokens.next()) {
		case "", ";":
			return false
		case "(":
			depth++
		case ")":
			depth--
		case "SELECT", "VALUES":
			if depth == 0 {
				return true
			}
		case "INSERT", "REPLACE", "UPDATE", "DELETE":
			if depth == 0 {
				return false
			}
		}
	}
}

func readPragma(tokens *sqlTokens) bool {
	name := tokens.next()
	tail := *tokens
	if tokens.next() == "." {
		name = tokens.next()
	} else {
		*tokens = tail
	}
	switch strings.ToLower(strings.Trim(name, "`\"'[]")) {
	case "table_info", "table_xinfo", "table_list", "index_info", "index_xinfo", "index_list",
		"foreign_key_list", "foreign_key_check", "integrity_check", "quick_check":
		return true
	case "application_id", "busy_timeout", "cache_size", "collation_list", "compile_options",
		"data_version", "database_list", "encoding", "foreign_keys", "freelist_count", "function_list",
		"journal_mode", "module_list", "page_count", "page_size", "pragma_list", "schema_version",
		"synchronous", "user_version":
		tail = *tokens
		next := tokens.next()
		*tokens = tail
		return next == "" || next == ";"
	default:
		return false
	}
}

// sqlTokens recognizes comments, quoted tokens, identifiers, and punctuation
// needed by the read guard. SQLite still parses and validates the statement.
type sqlTokens string

func (t *sqlTokens) next() string {
	s := string(*t)
	for {
		s = strings.TrimLeft(s, " \t\r\n\f\ufeff")
		switch {
		case strings.HasPrefix(s, "--"):
			_, s, _ = strings.Cut(s, "\n")
		case strings.HasPrefix(s, "/*"):
			_, s, _ = strings.Cut(s[2:], "*/")
		default:
			*t = sqlTokens(s)
			if s == "" {
				return ""
			}
			end := sqlTokenEnd(s)
			*t = sqlTokens(s[end:])
			return s[:end]
		}
	}
}

func sqlTokenEnd(s string) int {
	switch s[0] {
	case '\'', '"', '`':
		for i := 1; i < len(s); i++ {
			if s[i] == s[0] {
				if i+1 == len(s) || s[i+1] != s[0] {
					return i + 1
				}
				i++
			}
		}
		return len(s)
	case '[':
		if end := strings.IndexByte(s, ']'); end >= 0 {
			return end + 1
		}
		return len(s)
	default:
		i := 0
		for i < len(s) {
			c := s[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '$' || c >= 0x80) {
				break
			}
			i++
		}
		return max(1, i)
	}
}
