// Follows cd and other folder changes through a parsed command to find where each part of it runs.

package shell

import (
	"errors"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

const (
	maxDirEvals  = 32
	maxDirPlaces = 64
	maxDirPasses = 64
)

type dirState struct {
	dir   string
	known bool
	maybe []string
	ended bool
}

func (s dirState) same(t dirState) bool { return s.dir == t.dir && s.known == t.known }

func (s dirState) places() []string {
	switch {
	case s.ended:
		return nil
	case s.known:
		return []string{s.dir}
	}
	return s.maybe
}

func (s dirState) including(places ...[]string) dirState {
	s.maybe = nil
	for _, place := range slices.Concat(places...) {
		if len(s.maybe) < maxDirPlaces && !slices.Contains(s.maybe, place) {
			s.maybe = append(s.maybe, place)
		}
	}
	return s
}

func (a *analyzer) here() dirState {
	return dirState{dir: a.opts.Dir, known: !a.dirUnknown, maybe: a.places}
}

func (s dirState) join(name string) dirState {
	if strings.Contains(name, dynMark) {
		return dirState{dir: s.dir}
	}
	name = fileOperand(name)
	next := dirState{dir: cleanTarget(s.dir, name, false), known: s.known || filepath.IsAbs(name)}
	if !next.known {
		for _, place := range s.places() {
			next.maybe = append(next.maybe, cleanTarget(place, name, false))
		}
	}
	return next
}

type dirWalk struct {
	a      *analyzer
	states map[syntax.Node]dirState
	lost   dirState
	depth  int
	scoped bool
}

func (a *analyzer) dirMap(file *syntax.File) map[syntax.Node]dirState {
	states, _ := a.followDirs(file, a.here(), 0)
	return states
}

func (a *analyzer) inDir(state dirState, f func()) {
	savedDir, savedUnknown, savedPlaces := a.opts.Dir, a.dirUnknown, a.places
	defer func() { a.opts.Dir, a.dirUnknown, a.places = savedDir, savedUnknown, savedPlaces }()
	a.opts.Dir, a.dirUnknown, a.places = state.dir, !state.known, state.places()
	f()
}

func (a *analyzer) followDirs(file *syntax.File, in dirState, depth int) (map[syntax.Node]dirState, dirState) {
	w := &dirWalk{a: a, states: make(map[syntax.Node]dirState), lost: dirState{dir: in.dir}, depth: depth}
	var bodies []*syntax.Stmt
	syntax.Walk(file, func(n syntax.Node) bool {
		if f, ok := n.(*syntax.FuncDecl); ok && f.Name != nil {
			if a.dirFuncs == nil {
				a.dirFuncs = make(map[string]bool)
			}
			a.dirFuncs[f.Name.Value] = true
			bodies = append(bodies, f.Body)
		}
		a.noteDirVariables(n)
		return true
	})
	start := in
	if a.dirFuncsLost {
		start = w.lost.including(in.places(), a.dirVisited)
	}
	w.scoped = true
	for _, body := range bodies {
		w.stmt(body, start)
	}
	w.scoped = false
	_, after := w.stmts(file.Stmts, in)
	return w.states, after
}

func (a *analyzer) noteDirVariables(n syntax.Node) {
	note := func(name string) {
		a.homeChanged = a.homeChanged || name == "HOME"
		a.cdPathChanged = a.cdPathChanged || name == "CDPATH" || name == "cdable_vars"
	}
	switch n := n.(type) {
	case *syntax.Assign:
		if n.Name != nil {
			note(n.Name.Value)
		}
	case *syntax.WordIter:
		if n.Name != nil {
			note(n.Name.Value)
		}
	case *syntax.ParamExp:
		if n.Param != nil && n.Exp != nil {
			note(n.Param.Value)
		}
	case *syntax.Word:
		name, _, _ := strings.Cut(a.decodeWord(n).text, "=")
		note(name)
	}
}

func (w *dirWalk) join(x, y dirState) dirState {
	out := w.lost
	if x.same(y) {
		out = x
	}
	out = out.including(x.places(), y.places())
	out.ended = x.ended && y.ended
	return out
}

func (w *dirWalk) lose(in dirState, more ...string) (dirState, dirState) {
	_, after := w.unsettled(in, more)
	return after, after
}

func (w *dirWalk) unsettled(in dirState, dests []string) (ok, after dirState) {
	w.a.dirMoved = w.a.dirMoved || !in.same(w.lost)
	return w.lost.including(dests), w.lost.including(dests, in.places())
}

func (w *dirWalk) stmts(list []*syntax.Stmt, in dirState) (ok, after dirState) {
	ok, after = in, in
	for _, s := range list {
		ok, after = w.stmt(s, after)
	}
	return ok, after
}

func (w *dirWalk) stmt(s *syntax.Stmt, in dirState) (ok, after dirState) {
	if s == nil {
		return in, in
	}
	for _, r := range s.Redirs {
		w.record(r, in)
	}
	if s.Cmd == nil {
		return in, in
	}
	ok, after = w.command(s.Cmd, in)
	switch {
	case s.Background, s.Coprocess, s.Disown:
		return in, in
	case s.Negated:
		return after, after
	}
	return ok, after
}

func (w *dirWalk) record(node syntax.Node, in dirState) {
	syntax.Walk(node, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.CmdSubst:
			w.stmts(n.Stmts, in)
			return false
		case *syntax.ProcSubst:
			w.stmts(n.Stmts, in)
			return false
		case *syntax.CallExpr, *syntax.Redirect, *syntax.Assign:
			w.states[n] = in
		}
		return true
	})
}

func (w *dirWalk) command(cmd syntax.Command, in dirState) (ok, after dirState) {
	switch n := cmd.(type) {
	case *syntax.CallExpr:
		w.record(n, in)
		return w.call(n, in)
	case *syntax.BinaryCmd:
		if n.Op != syntax.AndStmt && n.Op != syntax.OrStmt {
			w.stmt(n.X, in)
			w.stmt(n.Y, in)
			return in, in
		}
		ok, after = w.stmt(n.X, in)
		if n.Op == syntax.AndStmt {
			okY, afterY := w.stmt(n.Y, ok)
			return okY, w.join(after, afterY)
		}
		_, afterY := w.stmt(n.Y, after)
		after = w.join(after, afterY).including(ok.places(), afterY.places())
		after.ended = ok.ended && afterY.ended
		return after, after
	case *syntax.Subshell:
		w.stmts(n.Stmts, in)
		return in, in
	case *syntax.Block:
		return w.stmts(n.Stmts, in)
	case *syntax.TimeClause:
		return w.stmt(n.Stmt, in)
	case *syntax.CoprocClause:
		w.stmt(n.Stmt, in)
		return in, in
	case *syntax.IfClause:
		after = w.scope(func() dirState { return w.branches(n, in) })
		return after, after
	case *syntax.WhileClause:
		return w.loop(in, func(start dirState) dirState {
			_, cond := w.stmts(n.Cond, start)
			_, body := w.stmts(n.Do, cond)
			return w.join(cond, body)
		})
	case *syntax.ForClause:
		w.record(n.Loop, in)
		return w.loop(in, func(start dirState) dirState {
			_, body := w.stmts(n.Do, start)
			return body
		})
	case *syntax.CaseClause:
		w.record(n.Word, in)
		after = w.scope(func() dirState {
			out, start := in, in
			for _, item := range n.Items {
				for _, pattern := range item.Patterns {
					w.record(pattern, in)
				}
				_, end := w.stmts(item.Stmts, start)
				out = w.join(out, end)
				start = in
				if item.Op != syntax.Break {
					start = end
				}
			}
			return out
		})
		return after, after
	case *syntax.FuncDecl:
		return in, in
	}
	w.record(cmd, in)
	return in, in
}

func (w *dirWalk) scope(f func() dirState) dirState {
	saved := w.scoped
	defer func() { w.scoped = saved }()
	w.scoped = true
	return f()
}

func (w *dirWalk) loop(in dirState, body func(dirState) dirState) (dirState, dirState) {
	after := w.scope(func() dirState {
		end := body(in)
		state := w.join(in, end)
		if in.same(end) && len(state.places()) == len(in.places()) {
			return in
		}
		for {
			count := len(state.maybe)
			end = body(state)
			state = state.including(state.places(), end.places())
			w.a.dirPasses++
			if len(state.maybe) == count || w.a.dirPasses > maxDirPasses {
				return state
			}
		}
	})
	return after, after
}

func (w *dirWalk) branches(n *syntax.IfClause, in dirState) dirState {
	_, cond := w.stmts(n.Cond, in)
	_, out := w.stmts(n.Then, cond)
	other := cond
	if n.Else != nil {
		other = w.branches(n.Else, cond)
	}
	return w.join(out, other)
}

func (w *dirWalk) literal(word *syntax.Word) (decodedWord, bool) {
	d := w.a.decodeWord(word)
	_, braced := braceWords(word)
	return d, !braced && d.pattern == "" && !strings.Contains(d.text, dynMark)
}

func (w *dirWalk) call(call *syntax.CallExpr, in dirState) (ok, after dirState) {
	args, functions := call.Args, true
	for len(args) > 0 {
		name, plain := w.literal(args[0])
		plain = plain || w.a.policy.AutoReview() && args[0].Lit() == name.text && (name.text == "[" || name.text == "[[")
		args = args[1:]
		if !plain {
			return w.lose(in)
		}
		if functions && w.a.dirFuncs[name.text] {
			if w.a.dirFuncsLost {
				return w.lose(in, w.a.dirVisited...)
			}
			return in, in
		}
		switch name.text {
		case "cd", "chdir":
			return w.cd(args, in)
		case "exit":
			in.ended = in.ended || len(args) <= 1
			return in, in
		case "pushd":
			dests, _ := w.destinations(args, in)
			return w.lose(in, dests...)
		case "popd", "source", ".":
			return w.lose(in)
		case "eval":
			return w.eval(args, in)
		case "command", "builtin":
			functions = false
			for len(args) > 0 {
				option, plain := w.literal(args[0])
				if !plain {
					return w.lose(in)
				}
				if !strings.HasPrefix(option.text, "-") {
					break
				}
				if option.text != "--" && strings.ContainsAny(option.text, "vV") {
					return in, in
				}
				args = args[1:]
				if option.text == "--" {
					break
				}
			}
		default:
			return in, in
		}
	}
	return in, in
}

func (w *dirWalk) eval(args []*syntax.Word, in dirState) (ok, after dirState) {
	w.a.dirEvals++
	if w.depth >= maxDepth || w.a.dirEvals > maxDirEvals {
		return w.lose(in)
	}
	var words []string
	for i, arg := range args {
		d, plain := w.literal(arg)
		if !plain {
			return w.lose(in)
		}
		if i == 0 && d.text == "--" {
			continue
		}
		words = append(words, d.text)
	}
	file, err := parse(strings.Join(words, " "), syntax.LangBash)
	if err != nil {
		return w.lose(in)
	}
	_, after = w.a.followDirs(file, in, w.depth+1)
	if !after.same(in) {
		return w.lose(in, after.places()...)
	}
	after = w.join(in, after)
	return after, after
}

func (w *dirWalk) cd(args []*syntax.Word, in dirState) (ok, after dirState) {
	dests, found := w.destinations(args, in)
	if !found || w.scoped && !in.same(dirState{dir: dests[0], known: true}) {
		return w.unsettled(in, dests)
	}
	dest := dirState{dir: dests[0], known: true}
	if dest.same(in) {
		return in, in
	}
	w.a.dirMoved = true
	return dest, w.lost.including(dests, in.places())
}

func (w *dirWalk) destinations(args []*syntax.Word, in dirState) (dests []string, found bool) {
	if w.a.remoteShell {
		return nil, false
	}
	if dir, ok := w.destination(args, in); ok {
		dests, found = []string{dir}, true
	} else if !in.known {
		for _, place := range in.places() {
			if dir, ok := w.destination(args, dirState{dir: place, known: true}); ok {
				dests = append(dests, dir)
			}
		}
	}
	w.a.dirVisited = dirState{}.including(w.a.dirVisited, dests).maybe
	return dests, found
}

func (w *dirWalk) destination(args []*syntax.Word, in dirState) (string, bool) {
	var operands []decodedWord
	options := true
	for _, arg := range args {
		d, plain := w.literal(arg)
		switch {
		case !plain || d.dynamic:
			return "", false
		case options && d.text == "--":
			options = false
		case options && len(d.text) > 1 && d.text[0] == '-':
			if strings.Trim(d.text[1:], "LP") != "" {
				return "", false
			}
		default:
			options = false
			operands = append(operands, d)
		}
	}
	if len(operands) == 0 {
		return w.home()
	}
	target := operands[0]
	if len(operands) > 1 || target.text == "" || target.text == "-" {
		return "", false
	}
	dir := target.text
	if target.tilde {
		home, known := w.home()
		if !known || (dir != "~" && !strings.HasPrefix(dir, "~/")) {
			return "", false
		}
		dir = home + dir[1:]
	}
	parts := strings.Split(filepath.ToSlash(dir), "/")
	if !filepath.IsAbs(dir) {
		_, cdPath := w.a.vars["CDPATH"]
		searched := (cdPath || w.a.cdPathChanged) && parts[0] != "." && parts[0] != ".."
		if !in.known || !filepath.IsAbs(in.dir) || searched {
			return "", false
		}
		dir = in.dir + string(filepath.Separator) + dir
	}
	return filepath.Clean(dir), !slices.Contains(parts, "..") || sameFolder(dir, filepath.Clean(dir))
}

func (w *dirWalk) home() (string, bool) {
	a := w.a
	_, set := a.vars["HOME"]
	return a.opts.Home, filepath.IsAbs(a.opts.Home) && !set && !a.homeChanged && !a.result.localPrivilege
}

func sameFolder(physical, logical string) bool {
	x, errX := filepath.EvalSymlinks(physical)
	y, errY := filepath.EvalSymlinks(logical)
	if errX != nil || errY != nil {
		return errors.Is(errX, fs.ErrNotExist) && errors.Is(errY, fs.ErrNotExist)
	}
	return x == y
}
