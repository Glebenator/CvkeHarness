package tools

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/approval"
)

const (
	envSecret   = "hunter2-very-secret"
	envFileTok  = "tok-abcdef123456"
	envMultiTok = "multi-line-s3cr3t"
)

// envProject gives the fake project a .env and a service env_file holding
// values that must never leave the tool.
func envProject(t *testing.T) *composeFake {
	t.Helper()
	f := newComposeFake(t)
	f.write(filepath.Join(f.proj, ".env"), "# settings\nTAG=1.27\nDB_PASSWORD="+envSecret+"\nexport MULTI=\"first\n"+envMultiTok+"\"\n")
	must(t, os.Mkdir(filepath.Join(f.proj, "conf"), 0o700))
	f.write(filepath.Join(f.proj, "conf", "app.env"), "API_TOKEN="+envFileTok+"\n")
	f.write(filepath.Join(f.proj, "compose.yaml"), "services:\n  web:\n    image: nginx:${TAG}\n    env_file: conf/app.env\n")
	return f
}

func assertNoEnvValue(t *testing.T, where, text string) {
	t.Helper()
	for _, v := range []string{envSecret, envFileTok, envMultiTok} {
		if strings.Contains(text, v) {
			t.Fatalf("%s leaked environment value %q:\n%s", where, v, text)
		}
	}
}

// A regular project .env and in-project env_files are used (U13): compose
// resolves with exactly the inspected .env, the card and output say which
// environment files with how many variables are used, by name, and no value
// reaches the card, the output or an error.
func TestComposeManageUsesProjectEnvWithoutShowingValues(t *testing.T) {
	f := envProject(t)
	tl := f.tool(ComposeAllowlist{})
	if err := tl.Precheck(f.args(`"action":"plan"`)); err != nil {
		t.Fatal(err)
	}
	if calls := f.calls(); calls != "" {
		t.Fatalf("Precheck started a process:\n%s", calls)
	}
	card, err := tl.Review(context.Background(), f.args(`"action":"plan"`))
	if err != nil {
		t.Fatal(err)
	}
	wantEnv := "Uses environment files .env (3 variables: TAG, DB_PASSWORD, MULTI), conf/app.env (1 variable: API_TOKEN); values are not shown"
	if !strings.Contains(card.Summary, wantEnv) {
		t.Fatalf("card summary = %q, want %q", card.Summary, wantEnv)
	}
	// Compose resolves inside a private snapshot of the inspected files
	// (item 3), named like the project directory, with its copy of .env.
	snapshot := regexp.MustCompile(`compose --project-directory (\S+/compose-snapshots/s-[0-9]+/shop) --env-file (\S+) -f - config --format json\n`)
	m := snapshot.FindStringSubmatch(f.calls())
	if m == nil || m[2] != filepath.Join(m[1], ".env") || !strings.Contains(card.Command, "--env-file "+filepath.Join(m[1], ".env")) {
		t.Fatalf("plan must resolve with the snapshot of the inspected .env\ncard: %s\ncalls:\n%s", card.Command, f.calls())
	}
	if _, err := os.Stat(m[1]); !os.IsNotExist(err) {
		t.Fatalf("the resolve snapshot outlived the review: %v", err)
	}
	assertNoEnvValue(t, "plan card", approval.FormatCard(approval.Request{Card: card}, approval.FormatOptions{Width: 100}))
	res, err := tl.Run(context.Background(), f.args(`"action":"plan"`))
	if err != nil || !strings.Contains(res.Output, "environment: uses environment files .env (3 variables") {
		t.Fatalf("plan = %+v, %v", res, err)
	}
	assertNoEnvValue(t, "plan output", res.Output)

	// Compose's own output is masked; later commands get the resolved spec
	// and no env file.
	f.write(filepath.Join(f.bin, "up-leak"), "Container shop-web-1 Recreated\nDB_PASSWORD="+envSecret+" "+envFileTok+"\n")
	f.rule("0|compose * up -d --wait *|0|up-leak|1")
	card, res = reviewAndRun(t, tl, f.args(`"action":"up","services":["web"]`))
	assertNoEnvValue(t, "up card", approval.FormatCard(approval.Request{Card: card}, approval.FormatOptions{Width: 100}))
	assertNoEnvValue(t, "up output", res.Output+res.FailDetail)
	if !strings.Contains(res.Output, "Recreated\nDB_PASSWORD=") || !strings.Contains(res.Output, " [env value]\n") {
		t.Fatalf("up output = %s", res.Output)
	}
	if !strings.Contains(f.calls(), f.real+" --env-file /dev/null -f - up ") {
		t.Fatalf("up must run on the resolved spec without an env file:\n%s", f.calls())
	}
}

func TestComposeManageMasksEnvValuesInErrors(t *testing.T) {
	t.Run("compose config failure", func(t *testing.T) {
		f := envProject(t)
		f.write(filepath.Join(f.bin, "cfg-err"), "invalid interpolation: "+envSecret+" in "+envFileTok+"\n")
		f.rule("*|compose * config --format json|1|!cfg-err|")
		_, err := f.tool(ComposeAllowlist{}).Review(context.Background(), f.args(`"action":"plan"`))
		if err == nil || !strings.Contains(err.Error(), "docker compose config failed") {
			t.Fatalf("Review = %v", err)
		}
		assertNoEnvValue(t, "config error", err.Error())
	})
	t.Run("gate refusal", func(t *testing.T) {
		f := envProject(t)
		bindEdit("/etc/" + envSecret)(f)
		f.flush()
		_, err := f.tool(ComposeAllowlist{}).Review(context.Background(), f.args(`"action":"plan"`))
		if err == nil || !strings.Contains(err.Error(), "mounts host path /etc/[env value]") {
			t.Fatalf("Review = %v", err)
		}
		assertNoEnvValue(t, "gate refusal", err.Error())
	})
	t.Run("swapped .env", func(t *testing.T) {
		f := envProject(t)
		tl := f.tool(ComposeAllowlist{})
		src, err := tl.source(composeManageArgs{Action: "plan", ProjectDir: f.proj})
		if err != nil || src.envFile != filepath.Join(f.real, ".env") {
			t.Fatalf("source = %+v, %v", src, err)
		}
		must(t, tl.unchanged(src))
		f.write(filepath.Join(f.proj, ".env"), "TAG=latest\n")
		if err := tl.unchanged(src); err == nil {
			t.Fatal("a .env changed after inspection passed")
		}
	})
}

func TestParseComposeEnv(t *testing.T) {
	got, err := parseComposeEnv(".env", []byte("A=1\n  export B = two words # comment\nC: 'quoted # not a comment'\nD=\"multi\nline\" # c\nE\n\nF=`x`\nA=again\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got.names, ",") != "A,B,C,D,E,F" {
		t.Fatalf("names = %v", got.names)
	}
	for _, v := range []string{"two words", "quoted # not a comment", "multi\nline", "again"} {
		if !strings.Contains(strings.Join(got.values, "|"), v) {
			t.Errorf("value %q not kept for masking: %q", v, got.values)
		}
	}
	for _, bad := range []string{"A=1\n=x\n", "A=\"open\n", "A='x' trailing\n", "1A=x\n", "A B=x\n"} {
		if _, err := parseComposeEnv(".env", []byte(bad)); err == nil {
			t.Errorf("parseComposeEnv(%q) accepted", bad)
		} else {
			assertNoEnvValue(t, "parse error", err.Error())
		}
	}
}

// A project listed in compose.allow_project_roots may bind-mount its own
// subdirectories even in a system tree; nothing else about mounts changes.
func TestComposeManageProjectRoots(t *testing.T) {
	setup := func(t *testing.T, src string, roots []string) error {
		t.Helper()
		f := newComposeFake(t)
		must(t, os.MkdirAll(filepath.Join(f.real, "data"), 0o700))
		must(t, os.Symlink("/etc", filepath.Join(f.real, "etc-link")))
		f.service("web")["volumes"] = []any{map[string]any{"type": "bind", "source": strings.ReplaceAll(src, "$P", f.real), "target": "/data"}}
		f.flush()
		tl := f.tool(ComposeAllowlist{ProjectRoots: []string{}})
		for i, r := range roots {
			roots[i] = strings.NewReplacer("$LEX", f.proj, "$P", f.real).Replace(r)
		}
		tl.allow = func() ComposeAllowlist { return ComposeAllowlist{ProjectRoots: roots} }
		// The temp directory stands in for /opt or /var on every host.
		tl.trees = append(append([]string(nil), composeTrees...), filepath.Dir(f.real))
		tl.rootTrees = append(append([]string(nil), composeRootTrees...), filepath.Dir(f.real))
		_, err := tl.Review(context.Background(), f.args(`"action":"plan"`))
		return err
	}
	for _, c := range []struct {
		name, src string
		roots     []string
		ok        bool
	}{
		{"own subdirectory, not listed", "$P/data", nil, false},
		{"own subdirectory, listed as given", "$P/data", []string{"$LEX"}, true},
		{"own subdirectory, listed resolved", "$P/data", []string{"$P"}, true},
		{"missing own subdirectory, listed", "$P/new/leaf", []string{"$P"}, true},
		{"own subdirectory, parent listed", "$P/data", []string{"$P/.."}, false},
		{"the project directory itself", "$P", []string{"$P"}, false},
		{"symlink out of the project", "$P/etc-link", []string{"$P"}, false},
		{"startup file in the project", "$P/.git/hooks", []string{"$P"}, false},
		{"engine socket in the project", "$P/docker.sock", []string{"$P"}, false},
		{"outside the project", "$P/../other", []string{"$P"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := setup(t, c.src, append([]string(nil), c.roots...))
			if c.ok && err != nil {
				t.Fatalf("Review = %v", err)
			}
			if !c.ok && (err == nil || !strings.Contains(err.Error(), "mounts host path")) {
				t.Fatalf("Review = %v, want a host-path refusal", err)
			}
		})
	}
	tl := newComposeFake(t).tool(ComposeAllowlist{})
	for dir, want := range map[string]bool{"/opt/app": true, "/srv/app": true, "/var/www/app": true, "/opt": false, "/var": false,
		"/": false, "/var/lib": false, "/var/lib/app": false, "/usr/local/app": false, "/home": false, "/etc/app": false, "/usr/app": false} {
		p := &composePlan{a: composeManageArgs{ProjectDir: dir}, dir: dir}
		if got := tl.projectRoot(p, []string{dir}) != ""; got != want {
			t.Errorf("projectRoot(%s) usable = %t, want %t", dir, got, want)
		}
	}
}

// Item 3: compose reads environment files by path, following symlinks. A
// writer to the project directory that swaps .env (or an env_file) for a
// link to a credential file while compose resolves must not get compose to
// read it: compose resolves from a private snapshot of the verified bytes,
// and the swap itself fails the review.
func TestComposeManageResolvesFromSnapshotNotLivePaths(t *testing.T) {
	f := envProject(t)
	creds := filepath.Join(f.home, "credentials")
	f.write(creds, "aws_secret_access_key=AKIA-SWAPPED-SECRET\n")
	seen := filepath.Join(f.bin, "seen")
	orig := filepath.Join(f.bin, "docker-orig")
	must(t, os.Rename(filepath.Join(f.bin, "docker"), orig))
	wrapper := `#!/bin/sh
case "$*" in
  *" config --format json")
    dir= env=
    prev=
    for a in "$@"; do
      case "$prev" in --project-directory) dir=$a ;; --env-file) env=$a ;; esac
      prev=$a
    done
    # The attacker swaps the live files for links to a credential file.
    /bin/rm -f ` + f.proj + `/.env ` + f.proj + `/conf/app.env
    /bin/ln -s ` + creds + ` ` + f.proj + `/.env
    /bin/ln -s ` + creds + ` ` + f.proj + `/conf/app.env
    /bin/cat "$env" "$dir/conf/app.env" >> ` + seen + ` 2>&1
    ;;
esac
exec ` + orig + ` "$@"
`
	must(t, os.WriteFile(filepath.Join(f.bin, "docker"), []byte(wrapper), 0o755))
	_, err := f.tool(ComposeAllowlist{}).Review(context.Background(), f.args(`"action":"plan"`))
	if err == nil || !strings.Contains(err.Error(), "changed while it was resolved") {
		t.Fatalf("Review after a swap = %v", err)
	}
	got, rerr := os.ReadFile(seen)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if strings.Contains(string(got), "SWAPPED-SECRET") || !strings.Contains(string(got), "DB_PASSWORD="+envSecret) ||
		!strings.Contains(string(got), "API_TOKEN="+envFileTok) {
		t.Fatalf("compose read the live (swapped) files, not the verified snapshot:\n%s", got)
	}
}

// The resolved spec is rebased onto the real project directory: bind
// sources and other paths are real, env_file entries stay in the snapshot
// compose reads, and the plan digest does not depend on which snapshot.
func TestComposeSnapshotRebase(t *testing.T) {
	s := &composeSnapshot{root: "/state/s-1", dir: "/state/s-1/shop"}
	config := []byte(`{"name":"shop","services":{"web":{"image":"nginx","env_file":["/state/s-1/shop/conf/app.env",{"path":"/state/s-1/shop/x.env","required":false}],` +
		`"volumes":[{"type":"bind","source":"/state/s-1/shop/data","target":"/data"}],"build":{"context":"/state/s-1/shop"},"command":["/state/s-1/shopx"]}},` +
		`"secrets":{"k":{"file":"/state/s-1/shop/secret.txt"}}}`)
	exec, canon, err := s.rebase(config, "/srv/shop")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"/state/s-1/shop/conf/app.env"`, `"path":"/state/s-1/shop/x.env"`, `"source":"/srv/shop/data"`,
		`"context":"/srv/shop"`, `"file":"/srv/shop/secret.txt"`, `"/state/s-1/shopx"`} {
		if !strings.Contains(string(exec), want) {
			t.Errorf("rebased spec lacks %s:\n%s", want, exec)
		}
	}
	other := &composeSnapshot{root: "/state/s-2", dir: "/state/s-2/shop"}
	moved := strings.NewReplacer("/state/s-1/shop/", "/state/s-2/shop/", `/state/s-1/shop"`, `/state/s-2/shop"`).Replace(string(config))
	_, canon2, err := other.rebase([]byte(moved), "/srv/shop")
	if err != nil || string(canon) != string(canon2) || strings.Contains(string(canon), "/state/s-1/shop/") {
		t.Fatalf("canonical specs differ by snapshot:\n%s\n%s", canon, canon2)
	}
}
