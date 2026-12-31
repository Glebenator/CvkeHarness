// Tests that compose host paths are resolved against the real project, never the resolve snapshot.

package tools

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func captureComposeConfigStdin(t *testing.T, f *composeFake) string {
	t.Helper()
	orig := filepath.Join(f.bin, "docker-orig")
	must(t, os.Rename(filepath.Join(f.bin, "docker"), orig))
	seen := filepath.Join(f.bin, "stdin-config")
	wrapper := "#!/bin/sh\ncase \"$*\" in *\" config --format json\") /bin/cat > " + seen + ";; esac\nexec " + orig + " \"$@\"\n"
	must(t, os.WriteFile(filepath.Join(f.bin, "docker"), []byte(wrapper), 0o755))
	return seen
}

func TestComposeManageResolvesRelativeBindsAgainstTheProject(t *testing.T) {
	f := newComposeFake(t)
	f.write(filepath.Join(f.proj, "compose.yaml"), "x-mounts: &mounts\n  - ../shared:/shared\nservices:\n  web:\n    image: nginx:1.27\n"+
		"    volumes:\n      - ../../../../Documents:/data:ro\n      - type: bind\n        source: conf\n        target: /conf\n        read_only: true\n"+
		"  db:\n    image: postgres:16\n    volumes: *mounts\n")
	docs := filepath.Join(f.real, "../../../../Documents")
	shared := filepath.Join(filepath.Dir(f.real), "shared")
	conf := filepath.Join(f.real, "conf")
	seen := captureComposeConfigStdin(t, f)
	f.service("web")["volumes"] = []any{
		map[string]any{"type": "bind", "source": docs, "target": "/data", "read_only": true},
		map[string]any{"type": "bind", "source": conf, "target": "/conf", "read_only": true},
	}
	f.service("db")["volumes"] = []any{map[string]any{"type": "bind", "source": shared, "target": "/shared"}}
	f.flush()
	tl := f.tool(ComposeAllowlist{})
	tl.trees = []string{"/etc"}
	card, err := tl.Review(t.Context(), f.args(`"action":"plan"`))
	if err != nil {
		t.Fatalf("Review: %v", err)
	}
	stdin, err := os.ReadFile(seen)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stdin), "../") || !strings.Contains(string(stdin), docs+":/data:ro") ||
		!strings.Contains(string(stdin), shared+":/shared") || !strings.Contains(string(stdin), conf) {
		t.Fatalf("docker compose config resolved relative host paths itself (against the snapshot):\n%s", stdin)
	}
	for _, want := range []string{docs + " (read-only)", conf + " (read-only)", shared + " (read-write)"} {
		if !strings.Contains(card.Summary, want) {
			t.Errorf("card does not show bind %s:\n%s", want, card.Summary)
		}
	}
}

func TestComposeManageRefusesVariableHostPaths(t *testing.T) {
	for name, vol := range map[string]string{
		"short variable source": "${DATA:-./data}:/data",
		"long variable source":  "{type: bind, source: \"${DATA}\", target: /data}",
		"other user home":       "~root/x:/data",
		"variable type":         "{type: \"${T}\", source: ./x, target: /data}",
	} {
		t.Run(name, func(t *testing.T) {
			f := newComposeFake(t)
			f.write(filepath.Join(f.proj, "compose.yaml"), "services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - "+vol+"\n")
			_, err := f.tool(ComposeAllowlist{}).Review(t.Context(), f.args(`"action":"plan"`))
			if err == nil || !strings.Contains(err.Error(), "cannot be resolved safely") {
				t.Fatalf("Review = %v", err)
			}
			if f.calls() != "" {
				t.Fatalf("docker ran for an unresolvable host path:\n%s", f.calls())
			}
		})
	}
}

func TestComposeManageRewritesHomeAndIncludedPaths(t *testing.T) {
	f := newComposeFake(t)
	must(t, os.MkdirAll(filepath.Join(f.proj, "inc"), 0o700))
	f.write(filepath.Join(f.proj, "inc", "extra.yaml"), "services:\n  extra:\n    image: nginx:1.27\n    volumes:\n      - ./data:/d\n")
	f.write(filepath.Join(f.proj, "compose.yaml"), "include:\n  - inc/extra.yaml\nservices:\n  web:\n    image: nginx:1.27\n    volumes:\n      - ~/cache:/cache\n"+
		"secrets:\n  k:\n    file: secret.txt\n")
	tl := f.tool(ComposeAllowlist{})
	src, err := tl.source(composeManageArgs{Action: "plan", ProjectDir: f.proj})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src.raw), filepath.Join(tl.home, "cache")+":/cache") || !strings.Contains(string(src.raw), filepath.Join(f.real, "secret.txt")) {
		t.Fatalf("main file not rewritten:\n%s", src.raw)
	}
	var inc []byte
	for _, ref := range src.refs {
		if ref.rel == filepath.Join("inc", "extra.yaml") {
			inc = ref.data
		}
	}
	if !strings.Contains(string(inc), filepath.Join(f.real, "inc", "data")+":/d") {
		t.Fatalf("included file not rewritten against its own directory:\n%s", inc)
	}
}

func TestComposeSnapshotRefusesPathsInTheSnapshotArea(t *testing.T) {
	s := &composeSnapshot{base: "/state/cs", root: "/state/cs/s-1", dir: "/state/cs/s-1/shop"}
	for _, src := range []string{"/state/cs/s-1/other", "/state/cs/s-2/shop/data", "/state/cs"} {
		config := []byte(`{"name":"shop","services":{"web":{"image":"nginx","volumes":[{"type":"bind","source":"` + src + `","target":"/d"}]}}}`)
		if _, _, err := s.rebase(config, "/srv/shop"); err == nil {
			t.Errorf("rebase accepted %s", src)
		}
	}
}

func TestComposeSnapshotBaseMustBePrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("compose_manage is unsupported on Windows")
	}
	for name, setup := range map[string]func(state string){
		"symlink": func(state string) {
			must(t, os.Mkdir(filepath.Join(state, "elsewhere"), 0o700))
			must(t, os.Symlink(filepath.Join(state, "elsewhere"), filepath.Join(state, "compose-snapshots")))
		},
		"group writable": func(state string) {
			must(t, os.Mkdir(filepath.Join(state, "compose-snapshots"), 0o700))
			must(t, os.Chmod(filepath.Join(state, "compose-snapshots"), 0o770))
		},
		"file": func(state string) {
			must(t, os.WriteFile(filepath.Join(state, "compose-snapshots"), nil, 0o600))
		},
	} {
		t.Run(name, func(t *testing.T) {
			state := t.TempDir()
			setup(state)
			if _, err := composeSnapshotBase(state); err == nil {
				t.Fatal("an unsafe snapshots base was accepted")
			}
		})
	}
	state := t.TempDir()
	if _, err := composeSnapshotBase(state); err != nil {
		t.Fatal(err)
	}
}
