package agent

import (
	"go/ast"
	"go/build"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
)

const modulePath = "github.com/glebenator/cvkeharness"

// TestOnlyDispatcherRunsTools type-checks every production package of the
// module (for linux, darwin and windows) and fails if anything other than
// agent/dispatch.go selects the Run method of a value whose type implements
// tools.Tool, so no code path can run a tool without the loop's
// authorization. The shell tool's own grant consumption is the second lock.
func TestOnlyDispatcherRunsTools(t *testing.T) {
	if testing.Short() {
		t.Skip("type-checks the whole module")
	}
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatal("module root not found")
	}
	var dirs []string
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && p != root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "testdata" || d.Name() == "docs") {
			return filepath.SkipDir
		}
		if d.IsDir() {
			dirs = append(dirs, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	std := importer.ForCompiler(fset, "source", nil)
	for _, goos := range []string{"linux", "darwin", "windows"} {
		ctx := build.Default
		ctx.GOOS, ctx.CgoEnabled = goos, false
		l := &moduleLoader{t: t, fset: fset, ctx: ctx, root: root, std: std, pkgs: map[string]*loaded{}}
		toolsPkg := l.load(modulePath + "/tools")
		obj := toolsPkg.pkg.Scope().Lookup("Tool")
		if obj == nil {
			t.Fatal("tools.Tool not found")
		}
		iface := obj.Type().Underlying().(*types.Interface)
		sites := 0
		for _, dir := range dirs {
			rel, _ := filepath.Rel(root, dir)
			ip := modulePath
			if rel != "." {
				ip += "/" + filepath.ToSlash(rel)
			}
			p := l.load(ip)
			if p == nil {
				continue
			}
			for sel, s := range p.info.Selections {
				if s.Obj().Name() != "Run" || (s.Kind() != types.MethodVal && s.Kind() != types.MethodExpr) {
					continue
				}
				recv := s.Recv()
				if !types.Implements(recv, iface) && !types.Implements(types.NewPointer(recv), iface) {
					continue
				}
				pos := fset.Position(sel.Pos())
				relFile, _ := filepath.Rel(root, pos.Filename)
				if filepath.ToSlash(relFile) != "agent/dispatch.go" {
					t.Errorf("%s: %s: Tool.Run selected outside the agent dispatcher (%s)", goos, pos, recv)
					continue
				}
				sites++
			}
		}
		if sites != 1 {
			t.Errorf("%s: want exactly one Tool.Run call site in agent/dispatch.go, found %d", goos, sites)
		}
	}
}

type loaded struct {
	pkg  *types.Package
	info *types.Info
}

// moduleLoader type-checks module packages from source for one GOOS.
// Standard library packages come from the source importer; third-party
// packages are stubbed (errors are ignored), which leaves every type that
// tools.Tool and its implementations are built from intact.
type moduleLoader struct {
	t    *testing.T
	fset *token.FileSet
	ctx  build.Context
	root string
	std  types.Importer
	pkgs map[string]*loaded
}

func (l *moduleLoader) Import(ip string) (*types.Package, error) {
	switch {
	case ip == modulePath || strings.HasPrefix(ip, modulePath+"/"):
		if p := l.load(ip); p != nil {
			return p.pkg, nil
		}
		return types.NewPackage(ip, path.Base(ip)), nil
	case !strings.Contains(strings.SplitN(ip, "/", 2)[0], "."):
		return l.std.Import(ip)
	default:
		name := path.Base(ip)
		if strings.HasPrefix(name, "v") && strings.Contains(ip, "/") {
			name = path.Base(path.Dir(ip))
		}
		name, _, _ = strings.Cut(name, ".")
		p := types.NewPackage(ip, name)
		p.MarkComplete()
		return p, nil
	}
}

func (l *moduleLoader) load(ip string) *loaded {
	if p, ok := l.pkgs[ip]; ok {
		return p
	}
	l.pkgs[ip] = nil
	dir := filepath.Join(l.root, filepath.FromSlash(strings.TrimPrefix(strings.TrimPrefix(ip, modulePath), "/")))
	bp, err := l.ctx.ImportDir(dir, 0)
	if err != nil || len(bp.GoFiles) == 0 {
		return nil
	}
	var files []*ast.File
	for _, name := range bp.GoFiles {
		f, err := parser.ParseFile(l.fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			l.t.Fatalf("parse %s: %v", name, err)
		}
		files = append(files, f)
	}
	info := &types.Info{Selections: map[*ast.SelectorExpr]*types.Selection{}}
	conf := types.Config{Importer: l, Error: func(error) {}, GoVersion: "go1.26", FakeImportC: true}
	pkg, _ := conf.Check(ip, l.fset, files, info)
	p := &loaded{pkg: pkg, info: info}
	l.pkgs[ip] = p
	return p
}
