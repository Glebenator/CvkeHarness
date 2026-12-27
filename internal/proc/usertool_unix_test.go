//go:build unix

// Tests finding a tool on the user's PATH without taking one from the project folder.

package proc

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFindUserTool(t *testing.T) {
	root := t.TempDir()
	tool := func(dir string) string {
		t.Helper()
		d := filepath.Join(root, dir)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "codex"), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return d
	}
	project, planted, user := filepath.Join(root, "work"), tool("work/bin"), tool("user/bin")
	linked := filepath.Join(root, "linked")
	if err := os.Symlink(planted, linked); err != nil {
		t.Fatal(err)
	}
	aliased := filepath.Join(root, "aliased")
	if err := os.Mkdir(aliased, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(planted, "codex"), filepath.Join(aliased, "codex")); err != nil {
		t.Fatal(err)
	}
	t.Chdir(planted)
	list := func(dirs ...string) string { return strings.Join(dirs, string(os.PathListSeparator)) }

	got, path, err := FindUserTool("codex", list("", ".", "bin", planted, linked, aliased, user), project)
	if err != nil || got != filepath.Join(user, "codex") {
		t.Fatalf("FindUserTool = %q, %v; want the user's copy", got, err)
	}
	if path != list(aliased, user) {
		t.Fatalf("search path = %q", path)
	}
	for _, dirs := range []string{list(planted), list(linked), list(aliased)} {
		if got, _, err := FindUserTool("codex", dirs, project); !errors.Is(err, ErrInProject) || got != "" {
			t.Fatalf("%s: FindUserTool = %q, %v; want ErrInProject", dirs, got, err)
		}
	}
	for _, dirs := range []string{"", ".", filepath.Join(root, "absent")} {
		if got, _, err := FindUserTool("codex", dirs, project); !errors.Is(err, ErrNotFound) || got != "" {
			t.Fatalf("%q: FindUserTool = %q, %v; want ErrNotFound", dirs, got, err)
		}
	}
}
