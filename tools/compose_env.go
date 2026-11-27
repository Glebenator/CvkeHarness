package tools

import (
	"cmp"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/internal/safefs"
	"github.com/glebenator/cvkeharness/internal/secrets"
)

// Environment files (the project .env and env_file entries) hold values the
// operator intends for the containers, often credentials. compose_manage
// reads one only when it is a regular, single-link file inside the project,
// reached without a symlink, and not a protected entry; it digests the
// bytes (so a swap is caught), keeps the variable NAMES for the card and
// output, and keeps the values only to mask them: no value is ever echoed
// into tool output, an Effect Card or an error.

// composeEnvName is a variable name compose_manage displays.
var composeEnvName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,127}$`)

// composeEnvMinMask is the shortest value masked in compose output: shorter
// values (1, yes, on) are not secrets and would garble every message.
const composeEnvMinMask = 4

// composeEnvFile is what the gate keeps of one environment file.
type composeEnvFile struct {
	rel    string   // path inside the project
	names  []string // variable names, in file order, unique
	values []string // values, only ever used to mask them
	// settings holds the last value of each Compose or engine setting
	// (composeEnvSetting), checked by composeEnvRefusal; never shown.
	settings map[string]string
}

// composeEnvNameOnly reports whether real is refused as a credential only
// because of its .env-style base name: with the name made neutral, nothing
// else (a directory such as .ssh, a key extension) marks it.
func composeEnvNameOnly(real string) bool {
	base := filepath.Base(real)
	if base != ".env" && !strings.HasPrefix(base, ".env.") {
		return false
	}
	neutral := filepath.Join(filepath.Dir(real), "env"+strings.TrimPrefix(base, ".env"))
	return !secrets.IsCredentialTarget(neutral)
}

// readComposeEnvFile reads an environment file rel (slash separated,
// inside dir) through safefs. A file safefs refuses only for its .env name
// is reopened from its safefs-held directory by openEnvAt, which applies
// every other safefs rule.
func readComposeEnvFile(dir *safefs.Dir, rel string, set protected.Set) ([]byte, string, error) {
	data, real, err := readProjectFile(dir, rel)
	if err == nil || !errors.Is(err, safefs.ErrProtected) || safefs.ProtectedEntry(err) != "" {
		return data, real, err
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	cur := dir
	for _, part := range parts[:len(parts)-1] {
		next, err := cur.OpenDir(part)
		if err != nil {
			return nil, "", err
		}
		defer next.Close()
		cur = next
	}
	name := parts[len(parts)-1]
	if !composeEnvNameOnly(cur.ChildPath(name)) {
		return nil, "", err
	}
	return openEnvAt(cur, name, set)
}

// parseComposeEnv reads the variable names and values of a dotenv file as
// Compose accepts it: blank lines, # comments, an optional "export ",
// NAME=VALUE or NAME: VALUE (or a bare NAME), values unquoted up to a " #"
// comment or quoted with ", ' or ` (possibly over several lines). A line
// that is none of these is refused by its number, never quoted: it may
// hold a value.
func parseComposeEnv(rel string, data []byte) (composeEnvFile, error) {
	out := composeEnvFile{rel: rel}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		sep := strings.IndexAny(line, "=:")
		name, value := line, ""
		if sep >= 0 {
			name, value = strings.TrimSpace(line[:sep]), strings.TrimLeft(line[sep+1:], " \t")
		}
		if !composeEnvName.MatchString(name) {
			return out, fmt.Errorf("environment file %s: line %d is not NAME=value", rel, i+1)
		}
		if q := cmp.Or(value, " ")[0]; q == '"' || q == '\'' || q == '`' {
			body, rest := value[1:], ""
			for end := closingQuote(body, q); end < 0; end = closingQuote(body, q) {
				if i+1 >= len(lines) {
					return out, fmt.Errorf("environment file %s: the quoted value of %s is not closed", rel, name)
				}
				i++
				body += "\n" + lines[i]
			}
			end := closingQuote(body, q)
			body, rest = body[:end], strings.TrimSpace(body[end+1:])
			if rest != "" && !strings.HasPrefix(rest, "#") {
				return out, fmt.Errorf("environment file %s: unexpected text after the quoted value of %s", rel, name)
			}
			value = body
		} else if c := strings.Index(value, " #"); c >= 0 {
			value = value[:c]
		}
		value = strings.TrimSpace(value)
		if composeEnvSetting(name) {
			if out.settings == nil {
				out.settings = map[string]string{}
			}
			out.settings[strings.ToUpper(name)] = value
		}
		if !slices.Contains(out.names, name) {
			out.names = append(out.names, name)
		}
		// The reviewed project name and tuning values are not secrets, and
		// masking the project name would garble every container name.
		public := strings.EqualFold(name, "COMPOSE_PROJECT_NAME") || slices.Contains(composeEnvTuning, strings.ToUpper(name))
		if len(value) >= composeEnvMinMask && !public && !slices.Contains(out.values, value) {
			out.values = append(out.values, value)
		}
	}
	return out, nil
}

// closingQuote is the index in s of the quote q that closes a value, -1 if
// none: a backslash escapes the next character inside double quotes.
func closingQuote(s string, q byte) int {
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && q == '"':
			i++
		case s[i] == q:
			return i
		}
	}
	return -1
}

// composeEnvSettings are the variable prefixes that configure Compose or
// the engine client rather than the containers (COMPOSE_PROFILES,
// COMPOSE_PROJECT_NAME, DOCKER_HOST, ...). An interpolation file (.env, an
// include's env_file) may not set them (composeEnvRefusal): the reviewed
// project, files, profiles and engine are named by the tool's arguments
// and the operator's environment, never by a file.
var composeEnvSettings = []string{"COMPOSE_", "DOCKER_", "BUILDKIT_"}

func composeEnvSetting(name string) bool {
	return slices.ContainsFunc(composeEnvSettings, func(p string) bool { return strings.HasPrefix(strings.ToUpper(name), p) })
}

// composeEnvTuning are the settings an interpolation file may set: they
// change how Compose reports progress or how many operations it runs at
// once, never which project, files, profiles, engine, credentials or
// images it uses, nor what it removes (COMPOSE_REMOVE_ORPHANS stays
// refused).
var composeEnvTuning = []string{
	"COMPOSE_ANSI", "COMPOSE_HTTP_TIMEOUT", "COMPOSE_IGNORE_ORPHANS", "COMPOSE_MENU", "COMPOSE_PARALLEL_LIMIT",
	"COMPOSE_PROGRESS", "COMPOSE_STATUS_STDOUT", "BUILDKIT_PROGRESS", "DOCKER_CLI_HINTS",
}

// composeEnvRefusal reports whether an interpolation file may not set the
// Compose or engine setting name to value, for the reviewed project. The
// project name is accepted when it repeats the reviewed one (Compose
// projects often pin it in .env); everything that selects the files,
// profiles, engine (DOCKER_HOST, DOCKER_CONTEXT, DOCKER_CONFIG, DOCKER_TLS*,
// DOCKER_CERT_PATH) or platform stays refused.
func composeEnvRefusal(name, value, project string) bool {
	switch name = strings.ToUpper(name); {
	case !composeEnvSetting(name):
		return false
	case name == "COMPOSE_PROJECT_NAME":
		return value != project
	}
	return !slices.Contains(composeEnvTuning, name)
}

// envSummary is the one-line, value-free description of the environment
// files the project uses: "uses environment file .env (2 variables: A, B)".
func envSummary(files []composeEnvFile) string {
	var parts []string
	for _, f := range files {
		const shown = 8
		names := f.names
		more := ""
		if len(names) > shown {
			names, more = names[:shown], fmt.Sprintf(" and %d more", len(f.names)-shown)
		}
		noun := "variables"
		if len(f.names) == 1 {
			noun = "variable"
		}
		desc := fmt.Sprintf("%s (%d %s", f.rel, len(f.names), noun)
		if len(names) > 0 {
			desc += ": " + strings.Join(names, ", ") + more
		}
		parts = append(parts, desc+")")
	}
	if len(parts) == 0 {
		return ""
	}
	noun := "file"
	if len(parts) > 1 {
		noun = "files"
	}
	return "uses environment " + noun + " " + strings.Join(parts, ", ") + "; values are not shown"
}

// envMasker replaces every environment value, longest first; mask then
// applies the shared secret mask (for compose's own output).
type envMasker []string

func newEnvMasker(files []composeEnvFile) envMasker {
	var values []string
	for _, f := range files {
		values = append(values, f.values...)
	}
	slices.SortFunc(values, func(a, b string) int { return cmp.Or(cmp.Compare(len(b), len(a)), cmp.Compare(a, b)) })
	return envMasker(slices.Compact(values))
}

func (m envMasker) mask(s string) string { return secrets.Mask(m.values(s)) }

// values replaces only the environment values, for the tool's own text.
func (m envMasker) values(s string) string {
	for _, v := range m {
		s = strings.ReplaceAll(s, v, "[env value]")
	}
	return s
}
