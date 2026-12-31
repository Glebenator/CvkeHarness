// Reads, parses, summarizes, and masks Docker Compose project .env and env_file files.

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

var composeEnvName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,127}$`)

const composeEnvMinMask = 4

type composeEnvFile struct {
	rel      string
	names    []string
	values   []string
	settings map[string]string
}

func composeEnvNameOnly(real string) bool {
	base := filepath.Base(real)
	if base != ".env" && !strings.HasPrefix(base, ".env.") {
		return false
	}
	neutral := filepath.Join(filepath.Dir(real), "env"+strings.TrimPrefix(base, ".env"))
	return !secrets.IsCredentialTarget(neutral)
}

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
		public := strings.EqualFold(name, "COMPOSE_PROJECT_NAME") || slices.Contains(composeEnvTuning, strings.ToUpper(name))
		if len(value) >= composeEnvMinMask && !public && !slices.Contains(out.values, value) {
			out.values = append(out.values, value)
		}
	}
	return out, nil
}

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

var composeEnvSettings = []string{"COMPOSE_", "DOCKER_", "BUILDKIT_"}

func composeEnvSetting(name string) bool {
	return slices.ContainsFunc(composeEnvSettings, func(p string) bool { return strings.HasPrefix(strings.ToUpper(name), p) })
}

var composeEnvTuning = []string{
	"COMPOSE_ANSI", "COMPOSE_HTTP_TIMEOUT", "COMPOSE_IGNORE_ORPHANS", "COMPOSE_MENU", "COMPOSE_PARALLEL_LIMIT",
	"COMPOSE_PROGRESS", "COMPOSE_STATUS_STDOUT", "BUILDKIT_PROGRESS", "DOCKER_CLI_HINTS",
}

func composeEnvRefusal(name, value, project string) bool {
	switch name = strings.ToUpper(name); {
	case !composeEnvSetting(name):
		return false
	case name == "COMPOSE_PROJECT_NAME":
		return value != project
	}
	return !slices.Contains(composeEnvTuning, name)
}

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

func (m envMasker) values(s string) string {
	for _, v := range m {
		s = strings.ReplaceAll(s, v, "[env value]")
	}
	return s
}
