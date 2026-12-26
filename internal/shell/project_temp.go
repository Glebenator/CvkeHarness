// Recognises the private temp folder that a sandboxed command reaches through $TMPDIR.

package shell

import (
	"path/filepath"
	"regexp"
	"strings"

	"github.com/glebenator/cvkeharness/internal/osroot"
)

const privateTempName = "cvkeharness-private-temp"

var tempExpansion = regexp.MustCompile(`\$(TMPDIR\b|\{TMPDIR\})`)

func privateTempFolder() string { return filepath.Join(osroot.TempDir(), privateTempName) }

var quoteMarks = strings.NewReplacer("\\\n", "", "'", "", `"`, "", `\`, "")

func onlyReadsTemp(command string) bool {
	return !strings.Contains(tempExpansion.ReplaceAllString(quoteMarks.Replace(command), ""), "TMPDIR")
}

func (a *analyzer) noteMove(source, folder string, remote bool) {
	if a.tempKnown && !remote && !a.guessing && under(cleanTarget(a.opts.Dir, folder, false), privateTempFolder()) {
		a.result.facts.recursive = true
		a.noteDelete(source)
	}
}
