package tools

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/internal/shell"
)

// The local half of the gate inspects the raw compose file and every file
// it would make compose read, before any process runs.
func TestComposeManageRawSources(t *testing.T) {
	for _, c := range []struct {
		name, compose, want string
		setup               func(f *composeFake)
	}{
		{name: ".env symlinked to a protected file", compose: "services: {web: {image: nginx}}\n", want: "project_dir: env file .env is reached through a symlink",
			setup: func(f *composeFake) {
				secret := filepath.Join(f.home, ".aws", "credentials")
				must(f.t, os.MkdirAll(filepath.Dir(secret), 0o700))
				f.write(secret, "aws_secret_access_key=x\n")
				must(f.t, os.Symlink(secret, filepath.Join(f.proj, ".env")))
			}},
		{name: "plain .env is used", compose: "services: {web: {image: nginx}}\n",
			setup: func(f *composeFake) { f.write(filepath.Join(f.proj, ".env"), "TAG=1\n") }},
		{name: ".env with a second hard link", compose: "services: {web: {image: nginx}}\n", want: "project_dir: env file .env has more than one hard link",
			setup: func(f *composeFake) {
				f.write(filepath.Join(f.proj, "other"), "A=s3cr3t\n")
				must(f.t, os.Link(filepath.Join(f.proj, "other"), filepath.Join(f.proj, ".env")))
			}},
		{name: ".env is a directory", compose: "services: {web: {image: nginx}}\n", want: "project_dir: env file .env is not a regular file",
			setup: func(f *composeFake) { must(f.t, os.Mkdir(filepath.Join(f.proj, ".env"), 0o700)) }},
		{name: ".env configuring compose", compose: "services: {web: {image: nginx}}\n",
			want: "project_dir: env file .env sets COMPOSE_PROFILES, which configures Compose",
			setup: func(f *composeFake) {
				f.write(filepath.Join(f.proj, ".env"), "TAG=1\nexport COMPOSE_PROFILES=s3cr3t\n")
			}},
		// I7b: the reviewed project name and tuning variables are accepted.
		{name: ".env repeating the project name and tuning compose is used", compose: "services: {web: {image: nginx}}\n",
			setup: func(f *composeFake) {
				f.write(filepath.Join(f.proj, ".env"), "COMPOSE_PROJECT_NAME=shop\nCOMPOSE_PARALLEL_LIMIT=2\nexport COMPOSE_ANSI=never\nBUILDKIT_PROGRESS=plain\n")
			}},
		{name: ".env naming another project", compose: "services: {web: {image: nginx}}\n",
			want:  `project_dir: env file .env sets COMPOSE_PROJECT_NAME to another project than the reviewed "shop"`,
			setup: func(f *composeFake) { f.write(filepath.Join(f.proj, ".env"), "COMPOSE_PROJECT_NAME=prod-shop\n") }},
		{name: ".env enabling engine TLS", compose: "services: {web: {image: nginx}}\n",
			want:  "project_dir: env file .env sets DOCKER_TLS_VERIFY",
			setup: func(f *composeFake) { f.write(filepath.Join(f.proj, ".env"), "DOCKER_TLS_VERIFY=1\n") }},
		{name: ".env removing orphans", compose: "services: {web: {image: nginx}}\n",
			want:  "project_dir: env file .env sets COMPOSE_REMOVE_ORPHANS",
			setup: func(f *composeFake) { f.write(filepath.Join(f.proj, ".env"), "COMPOSE_REMOVE_ORPHANS=true\n") }},
		{name: ".env adding env files", compose: "services: {web: {image: nginx}}\n",
			want:  "project_dir: env file .env sets COMPOSE_ENV_FILES",
			setup: func(f *composeFake) { f.write(filepath.Join(f.proj, ".env"), "COMPOSE_ENV_FILES=.env.prod\n") }},
		{name: ".env pointing at another engine", compose: "services: {web: {image: nginx}}\n",
			want:  "project_dir: env file .env sets DOCKER_HOST",
			setup: func(f *composeFake) { f.write(filepath.Join(f.proj, ".env"), "DOCKER_HOST: tcp://s3cr3t:2375\n") }},
		{name: ".env that is not dotenv", compose: "services: {web: {image: nginx}}\n",
			want:  "project_dir: env file: environment file .env: line 2 is not NAME=value",
			setup: func(f *composeFake) { f.write(filepath.Join(f.proj, ".env"), "A=1\ns3cr3t value here\n") }},
		{name: "include env_file configuring compose", compose: "include:\n  - path: base.yaml\n    env_file: .env.base\nservices: {}\n",
			want: "include: env_file .env.base sets COMPOSE_FILE",
			setup: func(f *composeFake) {
				f.write(filepath.Join(f.proj, "base.yaml"), "services: {}\n")
				f.write(filepath.Join(f.proj, ".env.base"), "COMPOSE_FILE=s3cr3t.yaml\n")
			}},
		{name: "env_file with a key extension", compose: "services:\n  web:\n    image: nginx\n    env_file: .env.pem\n",
			want:  "service web: env_file .env.pem is a protected or credential file",
			setup: func(f *composeFake) { f.write(filepath.Join(f.proj, ".env.pem"), "s3cr3t\n") }},
		{name: "env_file in a credential directory of the project", compose: "services:\n  web:\n    image: nginx\n    env_file: .aws/.env\n",
			want: "service web: env_file .aws/.env is a protected or credential file",
			setup: func(f *composeFake) {
				must(f.t, os.Mkdir(filepath.Join(f.proj, ".aws"), 0o700))
				f.write(filepath.Join(f.proj, ".aws", ".env"), "s3cr3t\n")
			}},
		{name: ".env env_file symlinked to a protected file", compose: "services:\n  web:\n    image: nginx\n    env_file: conf/.env\n",
			want: "service web: env_file conf/.env is reached through a symlink",
			setup: func(f *composeFake) {
				must(f.t, os.Mkdir(filepath.Join(f.proj, "conf"), 0o700))
				secret := filepath.Join(f.home, ".aws", "credentials")
				must(f.t, os.MkdirAll(filepath.Dir(secret), 0o700))
				f.write(secret, "aws_secret_access_key=x\n")
				must(f.t, os.Symlink(secret, filepath.Join(f.proj, "conf", ".env")))
			}},
		{name: "env_file at a protected file", want: "service web: env_file",
			setup: func(f *composeFake) {
				token := filepath.Join(f.home, ".cvkeharness", "secrets", "api_token")
				must(f.t, os.MkdirAll(filepath.Dir(token), 0o700))
				f.write(token, "secret\n")
				f.write(filepath.Join(f.proj, "compose.yaml"), "services:\n  web:\n    image: nginx\n    env_file: "+token+"\n")
			}},
		{name: "env_file escaping the project", compose: "services:\n  web:\n    image: nginx\n    env_file: [../../home/.ssh/id_ed25519]\n",
			want: "service web: env_file ../../home/.ssh/id_ed25519 is outside the project directory"},
		{name: "env_file with a .env name inside the project is used", compose: "services:\n  web:\n    image: nginx\n    env_file: .env.production\n",
			setup: func(f *composeFake) {
				f.write(filepath.Join(f.proj, ".env.production"), "A=1\nCOMPOSE_IS_FINE_FOR_A_CONTAINER=1\n")
			}},
		{name: "env_file through a symlink", compose: "services:\n  web:\n    image: nginx\n    env_file: [{path: conf/web.env}]\n",
			want: "service web: env_file conf/web.env is reached through a symlink",
			setup: func(f *composeFake) {
				must(f.t, os.Mkdir(filepath.Join(f.proj, "conf"), 0o700))
				f.write(filepath.Join(f.home, "web.env"), "A=1\n")
				must(f.t, os.Symlink(filepath.Join(f.home, "web.env"), filepath.Join(f.proj, "conf", "web.env")))
			}},
		{name: "env_file with a variable", compose: "services:\n  web:\n    image: nginx\n    env_file: ${HOME}/.ssh/id_ed25519\n",
			want: "service web: env_file ${HOME}/.ssh/id_ed25519 uses a variable"},
		{name: "label_file outside", compose: "services:\n  web:\n    image: nginx\n    label_file: /etc/passwd\n",
			want: "service web: label_file /etc/passwd is outside the project directory"},
		{name: "include outside", compose: "include:\n  - ../other/compose.yaml\nservices: {}\n",
			want: "include: file ../other/compose.yaml is outside the project directory"},
		{name: "include env_file outside", compose: "include:\n  - path: base.yaml\n    env_file: /etc/environment\nservices: {}\n",
			want:  "include: env_file /etc/environment is outside the project directory",
			setup: func(f *composeFake) { f.write(filepath.Join(f.proj, "base.yaml"), "services: {}\n") }},
		{name: "include project_directory", compose: "include:\n  - path: base.yaml\n    project_directory: /\nservices: {}\n",
			want:  "include: project_directory is not supported",
			setup: func(f *composeFake) { f.write(filepath.Join(f.proj, "base.yaml"), "services: {}\n") }},
		{name: "nested include reaching out", compose: "include: [sub/base.yaml]\nservices: {}\n",
			want: "service api: env_file ../../secret.env is outside the project directory",
			setup: func(f *composeFake) {
				must(f.t, os.Mkdir(filepath.Join(f.proj, "sub"), 0o700))
				f.write(filepath.Join(f.proj, "sub", "base.yaml"), "services:\n  api:\n    image: nginx\n    env_file: ../../secret.env\n")
			}},
		{name: "extends outside", compose: "services:\n  web:\n    extends: {file: /etc/compose.yaml, service: x}\n",
			want: "service web: extends: file /etc/compose.yaml is outside the project directory"},
		{name: "interpolated project name", compose: "name: ${PROJECT}\nservices: {}\n", want: `the compose file sets name: "${PROJECT}"`},
		{name: "in-project references are fine", compose: "include: [base.yaml]\nservices:\n  web:\n    image: nginx\n    env_file: [conf/web.env, {path: missing.env, required: false}]\n    extends: {file: base.yaml, service: common}\n",
			setup: func(f *composeFake) {
				must(f.t, os.Mkdir(filepath.Join(f.proj, "conf"), 0o700))
				f.write(filepath.Join(f.proj, "conf", "web.env"), "A=1\n")
				f.write(filepath.Join(f.proj, "base.yaml"), "services:\n  common:\n    image: nginx\n")
			}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newComposeFake(t)
			if c.compose != "" {
				f.write(filepath.Join(f.proj, "compose.yaml"), c.compose)
			}
			if c.setup != nil {
				c.setup(f)
			}
			tl := f.tool(ComposeAllowlist{})
			err := tl.Precheck(f.args(`"action":"up"`))
			if c.want == "" {
				if err != nil {
					t.Fatalf("Precheck = %v", err)
				}
			} else {
				if err == nil || !strings.Contains(err.Error(), c.want) || !errors.Is(err, ErrNotApprovable) {
					t.Fatalf("Precheck = %v, want a refusal containing %q", err, c.want)
				}
				if strings.Contains(err.Error(), "secret\n") || strings.Contains(err.Error(), "s3cr3t") || strings.Contains(err.Error(), "aws_secret") {
					t.Fatalf("refusal leaked file content: %v", err)
				}
			}
			if _, err := tl.Effects(f.args(`"action":"up"`)); err != nil {
				t.Fatalf("Effects depends only on the arguments: %v", err)
			}
			if calls := f.calls(); calls != "" {
				t.Fatalf("Precheck or Effects started a process:\n%s", calls)
			}
		})
	}
}

// What compose reads after the check must be what was checked.
func TestComposeManageReferencedFileSwapped(t *testing.T) {
	f := newComposeFake(t)
	env := filepath.Join(f.proj, "web.env")
	f.write(env, "A=1\n")
	f.write(filepath.Join(f.proj, "compose.yaml"), "services:\n  web:\n    image: nginx\n    env_file: web.env\n")
	tl := f.tool(ComposeAllowlist{})
	src, err := tl.source(composeManageArgs{Action: "plan", ProjectDir: f.proj})
	if err != nil {
		t.Fatal(err)
	}
	if err := tl.unchanged(src); err != nil {
		t.Fatal(err)
	}
	must(t, os.Remove(env))
	must(t, os.Symlink(filepath.Join(f.home, "anything"), env))
	if err := tl.unchanged(src); err == nil || !errors.Is(err, errComposeRefused) {
		t.Fatalf("a swapped env_file passed: %v", err)
	}
}

// The resolved project name must be the one the effects and the operator's
// confirmation name (M2): a model-chosen name: cannot steer the prefix.
func TestComposeManageProjectName(t *testing.T) {
	f := newComposeFake(t)
	f.config["name"] = "prod"
	f.flush()
	tl := f.tool(ComposeAllowlist{})
	eff, err := tl.Effects(f.args(`"action":"restart","services":["web"]`))
	if err != nil || eff[0].Target != "shop/web" {
		t.Fatalf("effects = %+v, %v", eff, err)
	}
	if _, err := tl.Review(t.Context(), f.args(`"action":"restart","services":["web"]`)); err == nil ||
		!strings.Contains(err.Error(), `resolved project name "prod", but the reviewed project is "shop"`) {
		t.Fatalf("Review = %v", err)
	}
	// A compose file may repeat the directory's name but not choose another.
	f.write(filepath.Join(f.proj, "compose.yaml"), "name: shop\nservices: {}\n")
	if err := tl.Precheck(f.args(`"action":"restart","services":["web"]`)); err != nil {
		t.Fatal(err)
	}
	f.write(filepath.Join(f.proj, "compose.yaml"), "name: prod\nservices: {}\n")
	if err := tl.Precheck(f.args(`"action":"restart","services":["web"]`)); err == nil ||
		!strings.Contains(err.Error(), `the compose file sets name: "prod", but compose_manage names the project after its directory ("shop")`) {
		t.Fatalf("Precheck = %v", err)
	}
	if got := composeDirProject("/srv/My.Shop_1"); got != "myshop_1" {
		t.Fatalf("composeDirProject = %q", got)
	}
}

func TestComposeResolveExisting(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "sym_etc")
	must(t, os.Symlink("/etc", link))
	etc, err := filepath.EvalSymlinks("/etc")
	must(t, err)
	if got, ok := resolveExisting(filepath.Join(link, "nonexistent", "leaf")); !ok || got != filepath.Join(etc, "nonexistent", "leaf") {
		t.Fatalf("resolveExisting = %q, %t", got, ok)
	}
	dangling := filepath.Join(dir, "dangling")
	must(t, os.Symlink(filepath.Join(dir, "missing"), dangling))
	if _, ok := resolveExisting(dangling); ok {
		t.Fatal("a dangling symlink resolved")
	}
	tl := newComposeFake(t).tool(ComposeAllowlist{})
	if !tl.hostCritical(filepath.Join(link, "nonexistent"), "") {
		t.Fatal("a missing leaf under a symlink to /etc is not critical")
	}
}

// Every startup entry of the shared list (shell.StartupEntries) is a
// host-critical mount in any home, at, beneath or above it.
func TestComposeStartupMountsUseTheSharedList(t *testing.T) {
	f := newComposeFake(t)
	tl := f.tool(ComposeAllowlist{})
	for _, home := range []string{f.home, "/home/other"} {
		for _, entry := range shell.StartupEntries() {
			if p := filepath.Join(home, entry); !tl.hostCritical(p, "") || !tl.hostCritical(filepath.Join(p, "child"), "") {
				t.Errorf("mount of %s is not host-critical", p)
			}
		}
		if !tl.hostCritical(filepath.Join(home, ".config"), "") {
			t.Errorf("mount of %s/.config (above .config/fish) is not host-critical", home)
		}
	}
}

// The capabilities cap_add may re-add unreviewed are exactly those both
// engines grant by default (U14): never one only Docker grants.
func TestComposeSafeCapsAreTheSharedEngineDefaults(t *testing.T) {
	docker := []string{"CHOWN", "DAC_OVERRIDE", "FSETID", "FOWNER", "MKNOD", "NET_RAW", "SETGID", "SETUID", "SETFCAP",
		"SETPCAP", "NET_BIND_SERVICE", "SYS_CHROOT", "KILL", "AUDIT_WRITE"}
	podman := []string{"CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "NET_BIND_SERVICE", "SETFCAP", "SETGID",
		"SETPCAP", "SETUID", "SYS_CHROOT"}
	var both []string
	for _, c := range docker {
		if slices.Contains(podman, c) {
			both = append(both, c)
		}
	}
	slices.Sort(both)
	got := slices.Sorted(slices.Values(composeSafeCaps))
	if !slices.Equal(got, both) {
		t.Fatalf("composeSafeCaps = %v, want the engines' shared defaults %v", got, both)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
