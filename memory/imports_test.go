package memory

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Read every production file, including platform variants. The dispatcher
// necessarily depends on the generic tool registry, which also constructs
// memory tools. Unlike the policy packages it cannot be tested for a
// transitive package dependency, so constrain its source imports and
// memory-specific tool references instead.
func TestAuthorizationImportGraph(t *testing.T) {
	const module = "github.com/glebenator/cvkeharness/"
	seen := map[string]bool{}
	parse := func(dir string, mode parser.Mode, visit func(string, *ast.File)) {
		t.Helper()
		path := filepath.Join("..", dir)
		entries, err := os.ReadDir(path)
		check(t, err)
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(path, name), nil, mode)
			check(t, err)
			visit(name, f)
		}
	}
	var checkGraph func(string)
	checkGraph = func(dir string) {
		if seen[dir] {
			return
		}
		seen[dir] = true
		parse(dir, parser.ImportsOnly, func(file string, f *ast.File) {
			for _, imp := range f.Imports {
				path, err := strconv.Unquote(imp.Path.Value)
				check(t, err)
				if path == module+"memory" || strings.HasPrefix(path, module+"memory/") {
					t.Errorf("authorization dependency %s/%s imports %s", dir, file, path)
				} else if dep, ok := strings.CutPrefix(path, module); ok {
					checkGraph(dep)
				}
			}
		})
	}
	for _, dir := range []string{"securitypolicy", "approval", "authority", "internal/shell"} {
		checkGraph(dir)
	}
	parse("agent", 0, func(file string, f *ast.File) {
		if file == "prompt.go" || file == "context.go" {
			return
		}
		var toolsAlias string
		for _, imp := range f.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			check(t, err)
			if path == module+"memory" || strings.HasPrefix(path, module+"memory/") {
				t.Errorf("agent/%s imports memory outside prompt assembly", file)
			}
			if path == module+"tools" {
				toolsAlias = "tools"
				if imp.Name != nil {
					toolsAlias = imp.Name.Name
				}
				if toolsAlias == "." {
					t.Errorf("agent/%s dot-imports tools, obscuring memory references", file)
				}
			} else if dep, ok := strings.CutPrefix(path, module); ok && dep != "memory" {
				checkGraph(dep)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				if x, ok := sel.X.(*ast.Ident); ok && x.Name == toolsAlias &&
					(strings.HasPrefix(sel.Sel.Name, "Memory") || sel.Sel.Name == "NewMemoryTools") {
					t.Errorf("agent/%s references %s outside prompt assembly", file, sel.Sel.Name)
				}
			}
			return true
		})
	})
}
