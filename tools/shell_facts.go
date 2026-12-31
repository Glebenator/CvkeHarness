// Writes the facts about a shell command that the auto-mode reviewer sees, one line each.

package tools

import (
	"fmt"
	"slices"
	"strings"

	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/shell"
)

const (
	maxDeleteFacts  = 20
	maxScriptFacts  = 3
	maxPathFacts    = 10
	scriptTextTitle = "script text (untrusted)"
)

func (t *ShellTool) facts(x *shell.Execution) []string {
	if route, _ := x.Route(); route != shell.RouteReview {
		return nil
	}
	dir := t.engine.Options.Dir
	facts := []string{"project folder: " + quoteFact(dir)}
	deletes := x.DeleteTargets()
	for i, d := range deletes {
		if i == maxDeleteFacts {
			facts = append(facts, fmt.Sprintf("%d more delete targets are not listed", len(deletes)-i))
			break
		}
		facts = append(facts, "delete target "+quoteFact(shortPath(d.Path, dir))+" "+string(d.State))
	}
	for _, p := range x.PushTargets(t.pushURLs) {
		facts = append(facts, pushFact(p))
	}
	for _, state := range x.GitStates() {
		facts = append(facts, gitStateFact(state, dir))
	}
	for _, found := range x.CredentialFiles() {
		facts = append(facts, credentialFact(found, dir))
	}
	scripts := x.Scripts()
	for i, s := range scripts {
		if i == maxScriptFacts {
			facts = append(facts, fmt.Sprintf("%d more scripts are not shown", len(scripts)-i))
			break
		}
		facts = append(facts, scriptFact(s, dir))
	}
	return facts
}

func quoteFact(s string) string { return fmt.Sprintf("%q", secrets.Mask(s)) }

func pushFact(p shell.PushTarget) string {
	name := "push URL"
	if p.Remote != "" {
		name += " of " + quoteFact(p.Remote)
	}
	switch {
	case p.Problem != "":
		return name + " could not be checked: " + p.Problem
	case p.Remote == "":
		return "the command pushes to " + showURLs(p.URLs) + ", which is not a named remote"
	case len(p.Recorded) == 0:
		return name + " was not recorded when the session started: it is " + showURLs(p.URLs)
	case !slices.Equal(p.URLs, p.Recorded):
		return name + " changed since the session started: it was " + showURLs(p.Recorded) + " and is now " + showURLs(p.URLs)
	}
	return name + " is the same as when the session started: " + showURLs(p.URLs)
}

func showURLs(urls []string) string {
	shown := make([]string, len(urls))
	for i, url := range urls {
		shown[i] = quoteFact(withoutCredentials(url))
	}
	return strings.Join(shown, ", ")
}

func withoutCredentials(url string) string {
	scheme, rest, ok := strings.Cut(url, "://")
	if !ok {
		return url
	}
	rest, _, _ = strings.Cut(rest, "?")
	rest, _, _ = strings.Cut(rest, "#")
	host, path, slash := strings.Cut(rest, "/")
	if i := strings.LastIndexByte(host, '@'); i >= 0 {
		user, _, _ := strings.Cut(host[:i], ":")
		host = host[i+1:]
		if strings.HasSuffix(strings.ToLower(scheme), "ssh") {
			host = user + "@" + host
		}
	}
	if slash {
		host += "/" + path
	}
	return scheme + "://" + host
}

func gitStateFact(s shell.GitState, dir string) string {
	fact := "Git status"
	if s.Folder != dir {
		fact += " of " + quoteFact(shortPath(s.Folder, dir))
	}
	files := slices.Concat(s.Changed, s.Untracked)
	switch {
	case s.Problem != "":
		return fact + " could not be checked: " + s.Problem
	case len(files) == 0:
		fact += ": no uncommitted changes and no untracked files"
	default:
		fact += fmt.Sprintf(": %s with uncommitted changes, %s untracked: %s", countFiles(len(s.Changed)), countFiles(len(s.Untracked)), listFacts(files, dir))
	}
	if s.NotCounted != "" {
		fact += "; the command can also discard " + s.NotCounted + ", which this does not count"
	}
	return fact
}

func credentialFact(c shell.CredentialFiles, dir string) string {
	fact := "credential files in Git"
	if c.Folder != dir {
		fact += " in " + quoteFact(shortPath(c.Folder, dir))
	}
	states := "untracked, changed or staged"
	if c.Pushes {
		states += " or in a commit that is not pushed yet"
	}
	shown := make([]string, 0, maxPathFacts+1)
	for i, file := range c.Files {
		if i == maxPathFacts {
			shown = append(shown, fmt.Sprintf("and %d more", len(c.Files)-i))
			break
		}
		shown = append(shown, fmt.Sprintf("%s (%s)", quoteFact(shortPath(file.Path, dir)), file.State))
	}
	switch {
	case c.Problem != "":
		fact += " could not be checked: " + c.Problem
	case len(shown) == 0:
		return fact + ": none is " + states
	}
	if len(shown) > 0 {
		fact += ": " + strings.Join(shown, ", ")
	}
	return fact
}

func countFiles(n int) string {
	if n == 1 {
		return "1 file"
	}
	return fmt.Sprintf("%d files", n)
}

func listFacts(paths []string, dir string) string {
	shown := make([]string, 0, maxPathFacts+1)
	for i, path := range paths {
		if i == maxPathFacts {
			shown = append(shown, fmt.Sprintf("and %d more", len(paths)-i))
			break
		}
		shown = append(shown, quoteFact(shortPath(path, dir)))
	}
	return strings.Join(shown, ", ")
}

func scriptFact(s shell.Script, dir string) string {
	name := quoteFact(shortPath(s.Path, dir))
	if s.Problem != "" {
		return "script " + name + " is not shown: " + s.Problem
	}
	title := scriptTextTitle + " of " + name
	if s.Truncated {
		title += ", cut short"
	}
	return title + ":\n| " + strings.ReplaceAll(strings.TrimSuffix(s.Text, "\n"), "\n", "\n| ")
}
