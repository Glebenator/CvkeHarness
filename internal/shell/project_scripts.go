// Finds and reads the script files that a project command names.

package shell

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/internal/safefs"
)

const maxScriptText = 8 << 10

func (a *analyzer) noteScript(value string) {
	if a.remoteShell || value == "" || value == "." || strings.Contains(value, dynMark) || a.floating(value, false) {
		return
	}
	if path := cleanTarget(a.opts.Dir, fileOperand(value), false); !slices.Contains(a.result.facts.scripts, path) {
		a.result.facts.scripts = append(a.result.facts.scripts, path)
	}
}

type interpreterGrammar struct {
	options optGrammar
	inline  []string
}

var interpreterGrammars = map[string]interpreterGrammar{
	"python": {valueOptions("WXcm"), []string{"c", "m"}},
	"node":   {valueOptions("repC", "require", "import", "eval", "print", "conditions"), []string{"e", "p", "--eval", "--print"}},
	"ruby":   {valueOptions("IreCEFKTx"), []string{"e"}},
	"perl":   {valueOptions("IeEMm"), []string{"e", "E"}},
}

var awkGrammar = optGrammar{value: "fFvEileW", optional: "dDLop", long: map[string]optKind{"file": optValue, "exec": optValue,
	"include": optValue, "field-separator": optValue, "assign": optValue, "load": optValue, "source": optValue}}

func (a *analyzer) interpretedScript(key string, args []string) {
	var opts []option
	var names []string
	switch key {
	case "awk", "gawk", "mawk", "nawk":
		opts, _, _ = scanOptions(awkGrammar, args)
		names = []string{"f", "E", "i", "--file", "--exec", "--include"}
	case "sed", "gsed":
		opts, _ = scanPermuted(sedOptions, args)
		names = []string{"f", "--file"}
	default:
		if strings.HasPrefix(key, "python") {
			key = "python"
		}
		g, ok := interpreterGrammars[key]
		if !ok {
			return
		}
		opts, start, _ := scanOptions(g.options, args)
		if start < len(args) && args[start] != "-" && !hasOption(opts, g.inline...) {
			a.noteScript(args[start])
		}
		return
	}
	for _, o := range opts {
		if slices.Contains(names, o.name) && o.value != "-" {
			a.noteScript(o.value)
		}
	}
}

type Script struct {
	Path      string
	SHA256    string
	Text      string
	Truncated bool
	Problem   string
}

func (x *Execution) Scripts() []Script { return slices.Clone(x.scripts) }

func (x *Execution) loadScripts() {
	opts := x.engine.Options
	project, ok := realPath(opts.Dir)
	fsys, err := safefs.New(safefs.Options{Protected: &opts.Protected})
	if !ok || err != nil {
		return
	}
	for _, path := range x.assessment.facts.scripts {
		real, ok := realPath(path)
		if !ok || !x.assessment.within(real, project) {
			continue
		}
		if scene := x.engine.Scene; scene != nil {
			x.scripts = append(x.scripts, scene.script(path))
			continue
		}
		x.scripts = append(x.scripts, readScript(fsys, path))
	}
}

func readScript(fsys *safefs.FS, path string) Script {
	s := Script{Path: path}
	f, err := fsys.OpenFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		s.Problem = "it does not exist"
		return s
	case errors.Is(err, safefs.ErrProtected):
		s.Problem = "it may hold credentials"
		return s
	case err != nil:
		s.Problem = "it could not be read"
		return s
	}
	defer f.Close()
	s.fill(f)
	return s
}

func (s *Script) fill(f io.Reader) {
	hash := sha256.New()
	head, err := io.ReadAll(io.TeeReader(io.LimitReader(f, maxScriptText+captureMargin), hash))
	rest, restErr := io.Copy(hash, f)
	if err != nil || restErr != nil {
		s.Problem = "it could not be read"
		return
	}
	s.SHA256 = hex.EncodeToString(hash.Sum(nil))
	if slices.Contains(head, 0) || !utf8.Valid(head) && rest == 0 {
		s.Problem = "it is not a text file"
		return
	}
	text, omitted := clipStream(head, int64(len(head))+rest, rest > 0, maxScriptText)
	s.Text, s.Truncated = strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && !unicode.IsPrint(r) {
			return '�'
		}
		return r
	}, text), omitted > 0
}

func (x *Execution) boundScripts() []string {
	var out []string
	for _, s := range x.scripts {
		out = append(out, s.Path, s.SHA256, s.Problem)
	}
	return out
}
