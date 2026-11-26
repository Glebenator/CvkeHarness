package agent

import (
	"go/ast"
	"go/types"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"
)

const modulePath = "github.com/glebenator/cvkeharness"

// TestOnlyDispatcherRunsTools type-checks every production package of the
// module with the real toolchain (for linux, darwin and windows; no type
// error is tolerated) and fails if anything other than agent/dispatch.go
// calls, or takes a method value of, a method named Run with the tool
// signature (context.Context, json.RawMessage) (tools.Result, error),
// whatever interface or concrete type declares it. That is how a tool
// runs, so no code path can run one without the loop's authorization. It
// also confines shell.Execution.Run, the shell engine's executor, to the
// shell tool and the engine itself: the shell tool's own grant consumption
// is the second lock.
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
	for _, goos := range []string{"linux", "darwin", "windows"} {
		t.Run(goos, func(t *testing.T) {
			cfg := &packages.Config{
				Mode: packages.NeedName | packages.NeedFiles | packages.NeedSyntax | packages.NeedTypes |
					packages.NeedTypesInfo | packages.NeedImports,
				Dir: root,
				Env: append(os.Environ(), "GOOS="+goos, "GOARCH=amd64", "CGO_ENABLED=0", "GOFLAGS=-mod=readonly"),
			}
			pkgs, err := packages.Load(cfg, "./...")
			if err != nil {
				t.Fatal(err)
			}
			var toolsPkg *packages.Package
			for _, p := range pkgs {
				for _, e := range p.Errors {
					t.Errorf("%s: %v", p.PkgPath, e)
				}
				for _, e := range p.TypeErrors {
					t.Errorf("%s: type error: %v", p.PkgPath, e)
				}
				if p.PkgPath == modulePath+"/tools" {
					toolsPkg = p
				}
			}
			if t.Failed() {
				t.Fatal("the module must type-check cleanly for this check to mean anything")
			}
			if toolsPkg == nil || toolsPkg.Types.Scope().Lookup("Result") == nil {
				t.Fatal("tools.Result not found")
			}
			sig := runSignature{
				ctx:    lookupType(t, toolsPkg, "context", "Context"),
				raw:    lookupType(t, toolsPkg, "encoding/json", "RawMessage"),
				result: toolsPkg.Types.Scope().Lookup("Result").Type(),
			}
			sites := 0
			for _, p := range pkgs {
				if p.PkgPath != modulePath && !strings.HasPrefix(p.PkgPath, modulePath+"/") {
					continue
				}
				for _, file := range p.Syntax {
					rel, _ := filepath.Rel(root, p.Fset.Position(file.Pos()).Filename)
					rel = filepath.ToSlash(rel)
					ast.Inspect(file, func(n ast.Node) bool {
						se, ok := n.(*ast.SelectorExpr)
						if !ok {
							return true
						}
						obj := p.TypesInfo.Uses[se.Sel]
						fn, ok := obj.(*types.Func)
						if !ok || fn.Name() != "Run" {
							return true
						}
						pos := p.Fset.Position(se.Sel.Pos())
						if isShellExecutionRun(fn) {
							if rel != "tools/shell.go" && !strings.HasPrefix(rel, "internal/shell/") {
								t.Errorf("%s: shell.Execution.Run used outside tools/shell.go and internal/shell", pos)
							}
							return true
						}
						if !sig.matches(fn.Type().(*types.Signature)) {
							return true
						}
						if rel != "agent/dispatch.go" {
							t.Errorf("%s: a tool Run method is called or taken as a value outside the agent dispatcher", pos)
							return true
						}
						sites++
						return true
					})
				}
			}
			if sites != 1 {
				t.Errorf("want exactly one tool Run call site in agent/dispatch.go, found %d", sites)
			}
		})
	}
}

type runSignature struct{ ctx, raw, result types.Type }

func (s runSignature) matches(sig *types.Signature) bool {
	params, results := sig.Params(), sig.Results()
	return params.Len() == 2 && results.Len() == 2 && !sig.Variadic() &&
		types.Identical(params.At(0).Type(), s.ctx) &&
		types.Identical(params.At(1).Type(), s.raw) &&
		types.Identical(results.At(0).Type(), s.result) &&
		types.Identical(results.At(1).Type(), types.Universe.Lookup("error").Type())
}

func isShellExecutionRun(fn *types.Func) bool {
	recv := fn.Type().(*types.Signature).Recv()
	if recv == nil {
		return false
	}
	t := recv.Type()
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	named, ok := t.(*types.Named)
	return ok && named.Obj().Name() == "Execution" && named.Obj().Pkg() != nil &&
		named.Obj().Pkg().Path() == modulePath+"/internal/shell"
}

// lookupType finds a named type in a package that from imports (directly
// or transitively).
func lookupType(t *testing.T, from *packages.Package, path, name string) types.Type {
	t.Helper()
	seen := map[*types.Package]bool{}
	var find func(*types.Package) types.Type
	find = func(p *types.Package) types.Type {
		if seen[p] {
			return nil
		}
		seen[p] = true
		if p.Path() == path {
			if obj := p.Scope().Lookup(name); obj != nil {
				return obj.Type()
			}
		}
		for _, imp := range p.Imports() {
			if typ := find(imp); typ != nil {
				return typ
			}
		}
		return nil
	}
	typ := find(from.Types)
	if typ == nil {
		t.Fatalf("%s.%s not found", path, name)
	}
	return typ
}
