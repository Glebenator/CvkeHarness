package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/securitypolicy"
)

var (
	dWebOld = "sha256:" + strings.Repeat("1", 64)
	dWebNew = "sha256:" + strings.Repeat("2", 64)
	dDBOld  = "sha256:" + strings.Repeat("3", 64)
	dDBNew  = "sha256:" + strings.Repeat("4", 64)
	idWeb   = "sha256:" + strings.Repeat("a", 64)
	idDB    = "sha256:" + strings.Repeat("b", 64)
)

// composeFake is a fake docker binary on an injected trusted PATH. It logs
// every argv, keeps a copy of every override file it is handed, and answers
// from a rules file: "phase|pattern|exit|output|next-phase", first match
// wins, where pattern is an sh case pattern over "$*", an output starting
// with "!" goes to stderr and "sleepN" sleeps N seconds (after the phase
// moves on).
type composeFake struct {
	t                     *testing.T
	bin, proj, real, home string
	overrides             []string
	config                map[string]any
}

const composeFakeScript = `#!/bin/sh
D=%q
printf '%%s\n' "$*" >> "$D/calls"
for a in "$@"; do case "$a" in *.rollback.json) [ -f "$a" ] && /bin/cp "$a" "$D/seen.${a##*/}";; esac; done
phase=$(/bin/cat "$D/phase")
case "$*" in *" -f - up "*) /bin/cat > "$D/stdin-up-$phase.json";; esac
while IFS='|' read -r ph pat code out next; do
  case "$phase" in $ph) ;; *) continue;; esac
  case "$*" in $pat)
    [ -n "$next" ] && printf '%%s' "$next" > "$D/phase"
    case "$out" in "") ;; sleep*) /bin/sleep "${out#sleep}";; !*) /bin/cat "$D/${out#!}" >&2;; *) /bin/cat "$D/$out";; esac
    exit "$code";;
  esac
done < "$D/rules"
echo "fake docker: no rule for: $*" >&2
exit 99
`

func newComposeFake(t *testing.T) *composeFake {
	t.Helper()
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("the fake docker is a POSIX sh script")
	}
	root := t.TempDir()
	f := &composeFake{t: t, bin: filepath.Join(root, "bin"), proj: filepath.Join(root, "shop"), home: filepath.Join(root, "home")}
	for _, d := range []string{f.bin, f.proj, f.home} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	f.write(filepath.Join(f.proj, "compose.yaml"), "services: {}\n")
	var err error
	if f.real, err = filepath.EvalSymlinks(f.proj); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.bin, "docker"), fmt.Appendf(nil, composeFakeScript, f.bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(composeFixture(t, "config-shop.json")), &f.config); err != nil {
		t.Fatal(err)
	}
	f.write(filepath.Join(f.bin, "phase"), "0")
	for name, body := range map[string]string{
		"ps-healthy.json": composeFixture(t, "ps-healthy.json"), "ps-unhealthy.json": composeFixture(t, "ps-unhealthy.json"),
		"ps-stopped.json": composeFixture(t, "ps-stopped.json"),
		"hash":            strings.Repeat("a", 64) + "\n", "hash-web": "web " + strings.Repeat("a", 64) + "\n", "hash-db": "db " + strings.Repeat("a", 64) + "\n",
		"id-web": idWeb + "\n", "id-db": idDB + "\n",
		"rd-web": `["nginx@` + dWebOld + `"]` + "\n", "rd-db": `["postgres@` + dDBOld + `"]` + "\n",
		"rd-web-new": `["nginx@` + dWebNew + `"]` + "\n", "rd-db-new": `["postgres@` + dDBNew + `"]` + "\n",
		"reg-web": `"` + dWebNew + `"` + "\n", "reg-db": `"` + dDBNew + `"` + "\n",
		"up-ok":   "Container shop-web-1 Recreated\nContainer shop-web-1 Healthy\n",
		"up-bad":  "Container shop-web-1 Recreated\ncontainer shop-web-1 is unhealthy\n",
		"stop-ok": "Container shop-web-1 Stopped\n", "nocompose": "docker: 'compose' is not a docker command.\n",
	} {
		f.write(filepath.Join(f.bin, name), body)
	}
	f.flush()
	return f
}

func realComposeBinary(t *testing.T, f *composeFake) string {
	t.Helper()
	path, err := filepath.EvalSymlinks(filepath.Join(f.bin, "docker"))
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func composeFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "compose_manage", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (f *composeFake) write(path, body string) {
	f.t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

// rule adds a higher-priority rule ahead of the defaults.
func (f *composeFake) rule(r string) {
	f.overrides = append(f.overrides, r)
	f.flush()
}

func (f *composeFake) flush() {
	f.t.Helper()
	cfg, err := json.Marshal(f.config)
	if err != nil {
		f.t.Fatal(err)
	}
	f.write(filepath.Join(f.bin, "config.json"), string(cfg))
	rules := append(append([]string(nil), f.overrides...),
		"*|compose * config --format json|0|config.json|",
		"0|compose * ps --all --format json|0|ps-healthy.json|",
		`*|inspect --format {{index .Config.Labels "com.docker.compose.config-hash"}} -- *|0|hash|`,
		"*|compose * config --hash web|0|hash-web|",
		"*|compose * config --hash db|0|hash-db|",
		"*|inspect --format {{.Image}} -- c0ffee00web1|0|id-web|",
		"*|inspect --format {{.Image}} -- c0ffee000db1|0|id-db|",
		// After a successful up (phase 1) the containers run the new digests.
		"1|image inspect --format {{json .RepoDigests}} -- "+idWeb+"|0|rd-web-new|",
		"1|image inspect --format {{json .RepoDigests}} -- "+idDB+"|0|rd-db-new|",
		"*|image inspect --format {{json .RepoDigests}} -- "+idWeb+"|0|rd-web|",
		"*|image inspect --format {{json .RepoDigests}} -- "+idDB+"|0|rd-db|",
		"*|buildx imagetools inspect --format {{json .Manifest.Digest}} -- nginx:1.27|0|reg-web|",
		"*|buildx imagetools inspect --format {{json .Manifest.Digest}} -- postgres:16|0|reg-db|",
		"0|compose * up -d --wait *|0|up-ok|1",
		"1|compose * ps --all --format json|0|ps-healthy.json|",
	)
	f.write(filepath.Join(f.bin, "rules"), strings.Join(rules, "\n")+"\n")
}

func (f *composeFake) service(name string) map[string]any {
	return f.config["services"].(map[string]any)[name].(map[string]any)
}

func (f *composeFake) tool(allow ComposeAllowlist) *composeManageTool {
	f.t.Helper()
	tl, err := NewComposeManage(ComposeManageConfig{Home: f.home, Host: "lab1", TrustedPath: []string{f.bin},
		GOOS: "linux", WaitTimeout: 30e9, Allow: allow})
	if err != nil {
		f.t.Fatal(err)
	}
	return tl.(*composeManageTool)
}

func (f *composeFake) args(extra string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"project_dir":%q,%s}`, f.proj, extra))
}

func (f *composeFake) calls() string {
	b, err := os.ReadFile(filepath.Join(f.bin, "calls"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		f.t.Fatal(err)
	}
	return string(b)
}

// upConfig is the config compose up was handed on stdin in phase.
func (f *composeFake) upConfig(phase string) map[string]any {
	f.t.Helper()
	var doc map[string]any
	b, err := os.ReadFile(filepath.Join(f.bin, "stdin-up-"+phase+".json"))
	if err != nil || json.Unmarshal(b, &doc) != nil {
		f.t.Fatalf("no up config for phase %s: %v", phase, err)
	}
	return doc
}

func (f *composeFake) seen(kind string) map[string]any {
	f.t.Helper()
	matches, _ := filepath.Glob(filepath.Join(f.bin, "seen.*."+kind+".json"))
	if len(matches) != 1 {
		f.t.Fatalf("seen %s overrides: %v", kind, matches)
	}
	var doc map[string]any
	b, _ := os.ReadFile(matches[0])
	if err := json.Unmarshal(b, &doc); err != nil {
		f.t.Fatal(err)
	}
	return doc
}

func overrideImage(doc map[string]any, svc string) string {
	s, _ := doc["services"].(map[string]any)[svc].(map[string]any)
	img, _ := s["image"].(string)
	return img
}

func reviewAndRun(t *testing.T, tl *composeManageTool, raw json.RawMessage) (approval.EffectCard, Result) {
	t.Helper()
	card, err := tl.Review(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	res, err := tl.Run(context.Background(), append(json.RawMessage(nil), raw...))
	if err != nil {
		t.Fatal(err)
	}
	return card, res
}

func TestComposeManageRejectsInjectionBeforeAnyProcess(t *testing.T) {
	f := newComposeFake(t)
	tl := f.tool(ComposeAllowlist{})
	for _, raw := range []string{
		string(f.args(`"action":"restart","services":["--privileged"]`)),
		string(f.args(`"action":"restart","services":["-f"]`)),
		string(f.args(`"action":"restart","services":["web;rm -rf /"]`)),
		string(f.args(`"action":"restart","services":["web","web"]`)),
		string(f.args(`"action":"up","services":[""]`)),
		string(f.args(`"action":"up","file":"-f"`)),
		string(f.args(`"action":"up","file":"--project-directory=/"`)),
		string(f.args(`"action":"up","file":"../compose.yaml"`)),
		string(f.args(`"action":"up","file":"sub/compose.yaml"`)),
		string(f.args(`"action":"down"`)),
		string(f.args(`"action":"up","command":"rm"`)),
		string(f.args(`"action":"stop","rollback_stateful":true`)),
		string(f.args(`"action":"restart"`)),
		`{"action":"up","project_dir":"-H=tcp://evil:2375"}`,
		`{"action":"up","project_dir":"shop"}`,
		`{"action":"up","project_dir":"/srv/shop\n"}`,
		`{"action":"up","project_dir":"/srv/shop"} {}`,
	} {
		raw := json.RawMessage(raw)
		if err := tl.Precheck(raw); err == nil {
			t.Errorf("Precheck accepted %s", raw)
		}
		if _, err := tl.Effects(raw); err == nil {
			t.Errorf("Effects accepted %s", raw)
		}
		if _, err := tl.Review(context.Background(), raw); err == nil {
			t.Errorf("Review accepted %s", raw)
		}
		if _, err := tl.Run(context.Background(), raw); err == nil {
			t.Errorf("Run accepted %s", raw)
		}
	}
	if calls := f.calls(); calls != "" {
		t.Fatalf("a process started for invalid arguments:\n%s", calls)
	}
}

func TestComposeManageGate(t *testing.T) {
	stateDir := "" // filled per fake: <home>/.cvkeharness
	for _, c := range []struct {
		name  string
		edit  func(f *composeFake)
		want  string
		allow ComposeAllowlist
	}{
		{"volumes_from", func(f *composeFake) { f.service("web")["volumes_from"] = []string{"db"} }, "volumes_from is unsupported", ComposeAllowlist{}},
		{"sysctls", func(f *composeFake) { f.service("web")["sysctls"] = map[string]string{"net.core.somaxconn": "2048"} }, "sysctls require", ComposeAllowlist{HostNamespaces: []string{"web"}}},
		{"cgroup_parent", func(f *composeFake) { f.service("web")["cgroup_parent"] = "system.slice" }, "cgroup_parent requires", ComposeAllowlist{HostNamespaces: []string{"web"}}},
		{"privileged", func(f *composeFake) { f.service("web")["privileged"] = true }, "service web: privileged: true", ComposeAllowlist{Privileged: []string{"web"}}},
		{"pid host", func(f *composeFake) { f.service("web")["pid"] = "host" }, "service web: pid: host", ComposeAllowlist{HostNamespaces: []string{"web"}}},
		{"network host", func(f *composeFake) { f.service("web")["network_mode"] = "host" }, "service web: network_mode: host", ComposeAllowlist{HostNamespaces: []string{"web"}}},
		{"ipc host", func(f *composeFake) { f.service("db")["ipc"] = "host" }, "service db: ipc: host", ComposeAllowlist{HostNamespaces: []string{"db"}}},
		{"userns host", func(f *composeFake) { f.service("web")["userns_mode"] = "host" }, "service web: userns_mode: host", ComposeAllowlist{HostNamespaces: []string{"web"}}},
		{"cap SYS_ADMIN", func(f *composeFake) { f.service("web")["cap_add"] = []string{"SYS_ADMIN"} }, "service web: cap_add SYS_ADMIN", ComposeAllowlist{CapAdd: []string{"SYS_ADMIN"}}},
		{"cap CAP_SYS_PTRACE", func(f *composeFake) { f.service("web")["cap_add"] = []string{"cap_sys_ptrace"} }, "service web: cap_add SYS_PTRACE", ComposeAllowlist{CapAdd: []string{"SYS_PTRACE"}}},
		{"cap ALL", func(f *composeFake) { f.service("web")["cap_add"] = []string{"ALL"} }, "service web: cap_add ALL", ComposeAllowlist{CapAdd: []string{"ALL"}}},
		{"cap NET_ADMIN", func(f *composeFake) { f.service("web")["cap_add"] = []string{"NET_ADMIN"} }, "service web: cap_add NET_ADMIN", ComposeAllowlist{CapAdd: []string{"NET_ADMIN"}}},
		{"devices", func(f *composeFake) {
			f.service("web")["devices"] = []any{map[string]any{"source": "/dev/kmsg", "target": "/dev/kmsg", "permissions": "rwm"}}
		}, "service web: devices /dev/kmsg", ComposeAllowlist{Devices: []string{"/dev/kmsg"}}},
		{"devices short syntax", func(f *composeFake) { f.service("web")["devices"] = []string{"/dev/fuse:/dev/fuse"} }, "service web: devices /dev/fuse", ComposeAllowlist{Devices: []string{"/dev/fuse"}}},
		{"seccomp unconfined", func(f *composeFake) { f.service("web")["security_opt"] = []string{"seccomp:unconfined"} }, `service web: security_opt "seccomp:unconfined" is not allowed`, ComposeAllowlist{Privileged: []string{"web"}}},
		{"seccomp unconfined with a space", func(f *composeFake) { f.service("web")["security_opt"] = []string{"seccomp: unconfined"} }, `service web: security_opt "seccomp: unconfined" is not allowed`, ComposeAllowlist{Privileged: []string{"web"}}},
		{"seccomp custom profile", func(f *composeFake) { f.service("web")["security_opt"] = []string{"seccomp=/srv/allow-all.json"} }, `service web: security_opt "seccomp=/srv/allow-all.json" is not allowed`, ComposeAllowlist{Privileged: []string{"web"}}},
		{"label spc_t", func(f *composeFake) { f.service("web")["security_opt"] = []string{"label=type:spc_t"} }, `service web: security_opt "label=type:spc_t" is not allowed`, ComposeAllowlist{Privileged: []string{"web"}}},
		{"apparmor unconfined", func(f *composeFake) { f.service("web")["security_opt"] = []string{"apparmor=unconfined"} }, `security_opt "apparmor=unconfined"`, ComposeAllowlist{Privileged: []string{"web"}}},
		{"no-new-privileges false", func(f *composeFake) { f.service("web")["security_opt"] = []string{"no-new-privileges:false"} }, `security_opt "no-new-privileges:false"`, ComposeAllowlist{Privileged: []string{"web"}}},
		{"device_cgroup_rules", func(f *composeFake) { f.service("web")["device_cgroup_rules"] = []string{"a *:* rwm"} }, "service web: device_cgroup_rules", ComposeAllowlist{Privileged: []string{"web"}}},
		{"gpus", func(f *composeFake) {
			f.service("web")["gpus"] = []any{map[string]any{"driver": "nvidia", "count": -1}}
		}, "service web: gpus", ComposeAllowlist{Privileged: []string{"web"}}},
		{"runtime", func(f *composeFake) { f.service("web")["runtime"] = "nvidia" }, "service web: runtime nvidia", ComposeAllowlist{Privileged: []string{"web"}}},
		{"device reservations", func(f *composeFake) {
			f.service("web")["deploy"] = map[string]any{"resources": map[string]any{"reservations": map[string]any{"devices": []any{map[string]any{"capabilities": []string{"gpu"}}}}}}
		}, "service web: deploy.resources.reservations.devices", ComposeAllowlist{Privileged: []string{"web"}}},
		{"use_api_socket", func(f *composeFake) { f.service("web")["use_api_socket"] = true }, "service web: use_api_socket", ComposeAllowlist{Privileged: []string{"web"}}},
		{"privileged hook", func(f *composeFake) {
			f.service("web")["post_start"] = []any{map[string]any{"command": "id", "privileged": true}}
		}, "service web: post_start/pre_stop hook runs privileged", ComposeAllowlist{Privileged: []string{"web"}}},
		{"unknown field", func(f *composeFake) { f.service("web")["future_host_access"] = true }, "service web: field future_host_access is not supported", ComposeAllowlist{}},
		{"unknown top-level", func(f *composeFake) { f.config["models"] = map[string]any{"m": map[string]any{}} }, "top-level models is not supported", ComposeAllowlist{}},
		{"pid container", func(f *composeFake) { f.service("web")["pid"] = "container:c0ffee000db1" }, "service web: pid container:c0ffee000db1 shares another container's namespace", ComposeAllowlist{HostNamespaces: []string{"web"}}},
		{"pid service", func(f *composeFake) { f.service("web")["pid"] = "service:db" }, "service web: pid service:db shares", ComposeAllowlist{HostNamespaces: []string{"web"}}},
		{"network container", func(f *composeFake) { f.service("web")["network_mode"] = "container:c0ffee000db1" }, "service web: network_mode container:c0ffee000db1 shares", ComposeAllowlist{HostNamespaces: []string{"web"}}},
		{"network service", func(f *composeFake) { f.service("web")["network_mode"] = "service:db" }, "service web: network_mode service:db shares", ComposeAllowlist{HostNamespaces: []string{"web"}}},
		{"ipc container", func(f *composeFake) { f.service("db")["ipc"] = "container:c0ffee00web1" }, "service db: ipc container:c0ffee00web1 shares", ComposeAllowlist{HostNamespaces: []string{"db"}}},
		{"ipc service", func(f *composeFake) { f.service("db")["ipc"] = "service:web" }, "service db: ipc service:web shares", ComposeAllowlist{HostNamespaces: []string{"db"}}},
		{"cap outside the allowlist", func(f *composeFake) { f.service("web")["cap_add"] = []string{"PERFMON"} }, "service web: cap_add PERFMON is not in the allowed capability set", ComposeAllowlist{CapAdd: []string{"PERFMON"}}},
		{"cap LINUX_IMMUTABLE", func(f *composeFake) { f.service("web")["cap_add"] = []string{"LINUX_IMMUTABLE"} }, "service web: cap_add LINUX_IMMUTABLE", ComposeAllowlist{CapAdd: []string{"LINUX_IMMUTABLE"}}},
		{"cap MAC_OVERRIDE", func(f *composeFake) { f.service("web")["cap_add"] = []string{"MAC_OVERRIDE"} }, "service web: cap_add MAC_OVERRIDE", ComposeAllowlist{CapAdd: []string{"MAC_OVERRIDE"}}},
		{"cap SYSLOG", func(f *composeFake) { f.service("web")["cap_add"] = []string{"SYSLOG"} }, "service web: cap_add SYSLOG", ComposeAllowlist{CapAdd: []string{"SYSLOG"}}},
		{"bind usr", bindEdit("/usr"), "service web: volumes mounts host path /usr", ComposeAllowlist{HostMounts: []string{"/usr"}}},
		{"bind var lib docker", bindEdit("/var/lib/docker"), "service web: volumes mounts host path /var/lib/docker", ComposeAllowlist{HostMounts: []string{"/var/lib/docker"}}},
		{"bind var spool cron", bindEdit("/var/spool/cron"), "service web: volumes mounts host path /var/spool/cron", ComposeAllowlist{HostMounts: []string{"/var/spool/cron"}}},
		{"bind opt", bindEdit("/opt"), "service web: volumes mounts host path /opt", ComposeAllowlist{HostMounts: []string{"/opt"}}},
		{"bind other home rc file", bindEdit("/home/bob/.bashrc"), "service web: volumes mounts host path /home/bob/.bashrc", ComposeAllowlist{HostMounts: []string{"/home/bob/.bashrc"}}},
		{"bind other home", bindEdit("/Users/bob"), "service web: volumes mounts host path /Users/bob", ComposeAllowlist{HostMounts: []string{"/Users/bob"}}},
		{"bind operator rc file", func(f *composeFake) { bindEdit(filepath.Join(f.home, ".zshenv"))(f) }, "mounts host path", ComposeAllowlist{}},
		{"bind launch agents", bindEdit("/Users/bob/Library/LaunchAgents/evil.plist"), "mounts host path /Users/bob/Library/LaunchAgents/evil.plist", ComposeAllowlist{}},
		{"bind symlinked parent, missing leaf", func(f *composeFake) {
			link := filepath.Join(filepath.Dir(f.real), "sym_etc")
			if err := os.Symlink("/etc", link); err != nil {
				f.t.Fatal(err)
			}
			bindEdit(filepath.Join(link, "nonexistent"))(f)
		}, "sym_etc/nonexistent", ComposeAllowlist{}},
		{"relative volume device", func(f *composeFake) {
			f.config["volumes"] = map[string]any{"pgdata": map[string]any{"driver_opts": map[string]any{"type": "none", "o": "bind", "device": "../../../../etc"}}}
		}, "volume pgdata: driver_opts.device ../../../../etc must be an absolute path", ComposeAllowlist{}},
		{"bind volume without device", func(f *composeFake) {
			f.config["volumes"] = map[string]any{"pgdata": map[string]any{"driver_opts": map[string]any{"type": "none", "o": "bind"}}}
		}, "volume pgdata: driver_opts.o bind without a device", ComposeAllowlist{}},
		{"shared propagation", func(f *composeFake) {
			f.service("web")["volumes"] = []any{map[string]any{"type": "bind", "source": "/srv/shop/data", "target": "/d", "bind": map[string]any{"propagation": "rshared"}}}
		}, "service web: volumes /srv/shop/data uses rshared mount propagation", ComposeAllowlist{Privileged: []string{"web"}}},
		{"secret outside the project", func(f *composeFake) {
			f.config["secrets"] = map[string]any{"token": map[string]any{"file": "/srv/elsewhere/token"}}
		}, "secret token: file /srv/elsewhere/token is outside the project directory", ComposeAllowlist{HostMounts: []string{"/srv/elsewhere/token"}}},
		{"bind root", bindEdit("/"), "service web: volumes mounts host path /", ComposeAllowlist{HostMounts: []string{"/"}}},
		{"bind etc", bindEdit("/etc"), "volumes mounts host path /etc", ComposeAllowlist{HostMounts: []string{"/etc"}}},
		{"bind etc child", bindEdit("/etc/nginx"), "volumes mounts host path /etc/nginx", ComposeAllowlist{HostMounts: []string{"/etc/nginx"}}},
		{"bind docker socket", bindEdit("/var/run/docker.sock"), "volumes mounts host path /var/run/docker.sock", ComposeAllowlist{HostMounts: []string{"/var/run/docker.sock"}}},
		{"bind podman socket", bindEdit("/srv/run/podman.sock"), "mounts host path /srv/run/podman.sock", ComposeAllowlist{HostMounts: []string{"/srv/run/podman.sock"}}},
		{"bind var (holds the socket)", bindEdit("/var"), "mounts host path /var", ComposeAllowlist{HostMounts: []string{"/var"}}},
		{"bind proc", bindEdit("/proc"), "mounts host path /proc", ComposeAllowlist{HostMounts: []string{"/proc"}}},
		{"bind sys", bindEdit("/sys/fs/cgroup"), "mounts host path /sys/fs/cgroup", ComposeAllowlist{HostMounts: []string{"/sys/fs/cgroup"}}},
		{"bind dev", bindEdit("/dev"), "mounts host path /dev", ComposeAllowlist{HostMounts: []string{"/dev"}}},
		{"bind root home", bindEdit("/root"), "mounts host path /root", ComposeAllowlist{HostMounts: []string{"/root"}}},
		{"bind home", bindEdit("/home"), "mounts host path /home", ComposeAllowlist{HostMounts: []string{"/home"}}},
		{"bind operator home", func(f *composeFake) { bindEdit(f.home)(f) }, "mounts host path", ComposeAllowlist{}},
		{"bind ssh dir", func(f *composeFake) { bindEdit(filepath.Join(f.home, ".ssh"))(f) }, "mounts host path", ComposeAllowlist{}},
		{"bind state dir", func(f *composeFake) { bindEdit(filepath.Join(f.home, ".cvkeharness", "compose-journal"))(f) }, "mounts host path", ComposeAllowlist{}},
		{"writable bind of a host-critical path", func(f *composeFake) {
			f.service("db")["volumes"] = []any{map[string]any{"type": "bind", "source": "/etc", "target": "/x"}}
		}, "service db: volumes mounts host path /etc", ComposeAllowlist{HostMounts: []string{"/etc"}}},
		{"secret file", func(f *composeFake) {
			f.config["secrets"] = map[string]any{"dbpass": map[string]any{"file": "/etc/shadow"}}
		}, "secret dbpass: file /etc/shadow is outside the project directory", ComposeAllowlist{HostMounts: []string{"/etc/shadow"}}},
		{"volume device", func(f *composeFake) {
			f.config["volumes"] = map[string]any{"pgdata": map[string]any{"driver_opts": map[string]any{"type": "none", "o": "bind", "device": "/etc"}}}
		}, "volume pgdata: driver_opts.device mounts host path /etc", ComposeAllowlist{HostMounts: []string{"/etc"}}},
		{"build context", func(f *composeFake) { f.service("web")["build"] = map[string]any{"context": "/srv/shop"} }, "service web: build: local build contexts are not supported", ComposeAllowlist{}},
		{"safe bind and capability", func(f *composeFake) {
			bindEdit("/srv/shop/data")(f)
			f.service("web")["cap_add"] = []string{"NET_BIND_SERVICE", "CHOWN", "SETUID"}
			f.service("web")["cap_drop"] = []string{"ALL"}
			f.service("web")["security_opt"] = []string{"no-new-privileges:true"}
			f.service("web")["x-notes"] = "extension fields are fine"
			f.config["secrets"] = map[string]any{"token": map[string]any{"file": filepath.Join(f.real, "secrets", "tls.key")}}
		}, "", ComposeAllowlist{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := newComposeFake(t)
			_ = stateDir
			c.edit(f)
			f.flush()
			if err := f.tool(ComposeAllowlist{}).Precheck(f.args(`"action":"plan"`)); err != nil {
				t.Fatalf("Precheck is local and must not see the resolved spec: %v", err)
			}
			_, err := f.tool(ComposeAllowlist{}).Review(t.Context(), f.args(`"action":"plan"`))
			if c.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) || !errors.Is(err, ErrNotApprovable) || !errors.Is(err, errComposeRefused) {
				t.Fatalf("Review = %v, want a refusal containing %q", err, c.want)
			}
			for _, raw := range []json.RawMessage{f.args(`"action":"up"`), f.args(`"action":"restart","services":["web"]`)} {
				if _, err := f.tool(ComposeAllowlist{}).Review(context.Background(), raw); err == nil && c.name != "build context" {
					t.Errorf("Review %s accepted the unsafe spec", raw)
				}
			}
			if c.name == "build context" {
				if _, err := f.tool(ComposeAllowlist{}).Review(t.Context(), f.args(`"action":"restart","services":["web"]`)); err != nil {
					t.Fatalf("restart of a build service refused: %v", err)
				}
				return
			}
			if len(c.allow.Privileged)+len(c.allow.HostNamespaces)+len(c.allow.CapAdd)+len(c.allow.HostMounts)+len(c.allow.Devices) > 0 {
				if _, err := f.tool(c.allow).Review(t.Context(), f.args(`"action":"plan"`)); err != nil {
					t.Fatalf("allowlisted item still refused: %v", err)
				}
			}
		})
	}
}

func bindEdit(src string) func(*composeFake) {
	return func(f *composeFake) {
		f.service("web")["volumes"] = []any{map[string]any{"type": "bind", "source": src, "target": "/data", "read_only": true}}
	}
}

func TestComposeManageRejectsNonImageDrift(t *testing.T) {
	f := newComposeFake(t)
	f.service("web")["environment"] = map[string]string{"CHANGED": "true"}
	f.write(filepath.Join(f.bin, "hash-web"), "web "+strings.Repeat("b", 64))
	f.flush()
	_, err := f.tool(ComposeAllowlist{}).Review(t.Context(), f.args(`"action":"up","services":["web"]`))
	if !errors.Is(err, ErrNotApprovable) || !strings.Contains(err.Error(), "non-image service configuration changed") {
		t.Fatalf("configuration drift should refuse: %v", err)
	}
	if strings.Contains(f.calls(), " up ") {
		t.Fatal("Compose ran a mutation during the preview")
	}
}

func TestComposeManagePrunesJournals(t *testing.T) {
	f := newComposeFake(t)
	tool := f.tool(ComposeAllowlist{})
	if err := os.MkdirAll(tool.journalDir, 0o700); err != nil {
		t.Fatal(err)
	}
	expired := filepath.Join(tool.journalDir, "shop-111111111111.rollback.json")
	recent := filepath.Join(tool.journalDir, "shop-222222222222.rollback.json")
	unrelated := filepath.Join(tool.journalDir, "notes.json")
	for _, path := range []string{expired, recent, unrelated} {
		f.write(path, "{}")
	}
	old := time.Now().Add(-31 * 24 * time.Hour)
	for _, path := range []string{expired, unrelated} {
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
	}
	// plan is a read: it must not delete rollback records (Q2).
	if _, err := tool.Run(t.Context(), f.args(`"action":"plan"`)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(expired); err != nil {
		t.Fatalf("plan pruned a journal: %v", err)
	}
	f.rule("*|compose * restart -- web|0|up-ok|")
	if _, res := reviewAndRun(t, tool, f.args(`"action":"restart","services":["web"]`)); res.Failed {
		t.Fatalf("restart = %+v", res)
	}
	if _, err := os.Stat(expired); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired journal remains: %v", err)
	}
	for _, path := range []string{recent, unrelated} {
		if _, err := os.Stat(path); err != nil {
			t.Fatal(err)
		}
	}
}

func TestComposeManageSpecCap(t *testing.T) {
	f := newComposeFake(t)
	f.config["x-pad"] = strings.Repeat("a", composeSpecCap)
	f.flush()
	_, err := f.tool(ComposeAllowlist{}).Review(t.Context(), f.args(`"action":"plan"`))
	if err == nil || !strings.Contains(err.Error(), "larger than 512 KB") || !errors.Is(err, ErrNotApprovable) {
		t.Fatalf("Review = %v", err)
	}
	f.config["x-pad"] = strings.Repeat("a", composeSpecCap-4096)
	f.flush()
	if _, err := f.tool(ComposeAllowlist{}).Review(t.Context(), f.args(`"action":"plan"`)); err != nil {
		t.Fatalf("spec under the cap refused: %v", err)
	}
}

func TestComposeManageUnsupportedHosts(t *testing.T) {
	f := newComposeFake(t)
	tl, err := NewComposeManage(ComposeManageConfig{Home: f.home, TrustedPath: []string{f.bin}, GOOS: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	if err := tl.(Prechecker).Precheck(f.args(`"action":"plan"`)); err == nil || !strings.Contains(err.Error(), "Linux and macOS") || !errors.Is(err, ErrNotApprovable) {
		t.Fatalf("windows Precheck = %v", err)
	}
	if f.calls() != "" {
		t.Fatal("a process started on an unsupported OS")
	}
	f.rule("*|compose * config *|1|!nocompose|")
	if _, err := f.tool(ComposeAllowlist{}).Review(t.Context(), f.args(`"action":"plan"`)); err == nil || !strings.Contains(err.Error(), "no docker compose v2") {
		t.Fatalf("missing compose plugin Review = %v", err)
	}
	empty := t.TempDir()
	tl, _ = NewComposeManage(ComposeManageConfig{Home: f.home, TrustedPath: []string{empty}, GOOS: "linux"})
	if err := tl.(Prechecker).Precheck(f.args(`"action":"plan"`)); err == nil || !strings.Contains(err.Error(), "docker not found") {
		t.Fatalf("missing docker Precheck = %v", err)
	}
}

func TestComposeManageProtectedProjectDir(t *testing.T) {
	f := newComposeFake(t)
	ssh := filepath.Join(f.home, ".ssh")
	if err := os.MkdirAll(ssh, 0o700); err != nil {
		t.Fatal(err)
	}
	raw := json.RawMessage(fmt.Sprintf(`{"action":"plan","project_dir":%q}`, ssh))
	if err := f.tool(ComposeAllowlist{}).Precheck(raw); err == nil || !errors.Is(err, ErrNotApprovable) {
		t.Fatalf("Precheck = %v", err)
	}
	if f.calls() != "" {
		t.Fatal("a process started for a protected project_dir")
	}
}

func TestComposeManageEffects(t *testing.T) {
	f := newComposeFake(t)
	tl := f.tool(ComposeAllowlist{})
	eff, err := tl.Effects(f.args(`"action":"up","services":["web","db"]`))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, e := range eff {
		got[e.Setting+" "+e.Target]++
	}
	want := map[string]int{securitypolicy.SettingContainerChanges + " shop/web": 1, securitypolicy.SettingContainerChanges + " shop/db": 1,
		securitypolicy.SettingNetworkAccess + " ": 1}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("effects = %v", got)
	}
	plan, _ := tl.Effects(f.args(`"action":"plan"`))
	if len(plan) != 2 || plan[0].Setting != securitypolicy.SettingReadCommands || plan[1].Setting != securitypolicy.SettingNetworkAccess {
		t.Fatalf("plan effects = %+v", plan)
	}
	card, err := tl.Review(context.Background(), f.args(`"action":"plan"`))
	if err != nil || card.DryRun || card.Confined || approval.EffectiveTier(card) != approval.Tier1 {
		t.Fatalf("plan card = %+v, %v", card, err)
	}
}

func TestComposeManageUpPinsDigestsAndJournals(t *testing.T) {
	f := newComposeFake(t)
	tl := f.tool(ComposeAllowlist{})
	card, res := reviewAndRun(t, tl, f.args(`"action":"up"`))
	if res.Failed || res.Taint != "compose_manage:shop" || !strings.Contains(res.Output, "verified running and healthy on the reviewed digests") {
		t.Fatalf("result = %+v", res)
	}
	if strings.Contains(res.Output+card.Summary+card.Command, "hunter2") {
		t.Fatal("a .env value leaked into the output or card")
	}
	journals, _ := filepath.Glob(filepath.Join(f.home, ".cvkeharness", "compose-journal", "shop-*.rollback.json"))
	if len(journals) != 1 {
		t.Fatalf("journals = %v", journals)
	}
	wantUp := fmt.Sprintf("compose --project-directory %s --env-file /dev/null -f - up -d --wait --wait-timeout 30 --no-deps -- db web", f.real)
	if !strings.Contains(f.calls(), wantUp+"\n") || card.Command != realComposeBinary(t, f)+" "+wantUp {
		t.Fatalf("up argv missing\nwant %s\ncalls:\n%s\ncard: %s", wantUp, f.calls(), card.Command)
	}
	// The digests are pinned in the reviewed config itself, on stdin.
	pinned := f.upConfig("0")
	if overrideImage(pinned, "web") != "nginx@"+dWebNew || overrideImage(pinned, "db") != "postgres@"+dDBNew || pinned["name"] != "shop" {
		t.Fatalf("pinned config = %v", pinned)
	}
	info, err := os.Stat(journals[0])
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("journal mode = %v, %v", info, err)
	}
	b, _ := os.ReadFile(journals[0])
	var journal map[string]any
	if err := json.Unmarshal(b, &journal); err != nil || overrideImage(journal, "web") != "nginx@"+dWebOld || overrideImage(journal, "db") != "postgres@"+dDBOld {
		t.Fatalf("journal = %s", b)
	}
	if dir, _ := os.Stat(filepath.Dir(journals[0])); dir.Mode().Perm() != 0o700 {
		t.Fatalf("journal dir mode = %v", dir.Mode())
	}
}

func TestComposeManageStatefulGuard(t *testing.T) {
	for _, c := range []struct {
		name     string
		changing bool
		volumes  []any
		want     bool
	}{
		{"changing image, writable named volume", true, []any{map[string]any{"type": "volume", "source": "webdata", "target": "/d"}}, true},
		{"changing image, writable bind", true, []any{map[string]any{"type": "bind", "source": "/srv/shop/data", "target": "/d"}}, true},
		{"changing image, read-only mounts only", true, []any{map[string]any{"type": "volume", "source": "webdata", "target": "/d", "read_only": true}, map[string]any{"type": "tmpfs", "target": "/tmp"}}, false},
		{"same image, writable named volume", false, []any{map[string]any{"type": "volume", "source": "webdata", "target": "/d"}}, false},
		{"same image, no writable mount", false, nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newComposeFake(t)
			f.service("web")["volumes"] = c.volumes
			if !c.changing {
				f.write(filepath.Join(f.bin, "reg-web"), `"`+dWebOld+`"`)
				f.write(filepath.Join(f.bin, "id-web"), "sha256:"+strings.Repeat("a", 64))
			}
			f.flush()
			raw := f.args(`"action":"up","services":["web"]`)
			p, err := f.tool(ComposeAllowlist{}).plan(context.Background(), raw)
			if err != nil {
				t.Fatal(err)
			}
			if s := p.services[0]; s.Stateful != c.want || s.Changing != c.changing {
				t.Fatalf("plan = %+v", s)
			}
			card, err := f.tool(ComposeAllowlist{}).Review(context.Background(), raw)
			if err != nil {
				t.Fatal(err)
			}
			if tier := approval.MinimumTier(card); (tier == approval.Tier2) != c.want {
				t.Fatalf("tier = %v for %+v", tier, card.Changes)
			}
		})
	}
}

var composeGoldenDigest = regexp.MustCompile(`shop-[0-9a-f]{12}\.`)

func TestComposeManageCards(t *testing.T) {
	for _, c := range []struct {
		name, args string
		env        bool
	}{
		{"card-stateless-update.txt", `"action":"up","services":["web"]`, false},
		{"card-stateful-update.txt", `"action":"up","services":["db"]`, false},
		{"card-stop.txt", `"action":"stop"`, false},
		{"card-env-restart.txt", `"action":"restart","services":["web","db"]`, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newComposeFake(t)
			if c.env {
				f.write(filepath.Join(f.proj, ".env"), "TAG=1.27\nPOSTGRES_PASSWORD=hunter2-very-secret\n")
			}
			card, err := f.tool(ComposeAllowlist{}).Review(context.Background(), f.args(c.args))
			if err != nil {
				t.Fatal(err)
			}
			if c.name == "card-stateful-update.txt" && (approval.SalientTarget(card) != "shop/db" || card.Reversibility != approval.Irreversible) {
				t.Fatalf("stateful card = %+v", card)
			}
			r := strings.NewReplacer(realComposeBinary(t, f), "/usr/bin/docker", f.real, "/srv/shop",
				filepath.Join(f.home, ".cvkeharness"), "/var/lib/cvkeharness")
			card.Command = composeGoldenDigest.ReplaceAllString(r.Replace(card.Command), "shop-<plan>.")
			if len(card.PlanDigest) != 64 {
				t.Fatalf("invalid plan digest %q", card.PlanDigest)
			}
			card.PlanDigest = "<reviewed digest>"
			got := approval.FormatCard(approval.Request{Card: card}, approval.FormatOptions{Width: 100})
			if os.Getenv("CVKE_UPDATE_COMPOSE_GOLDENS") == "1" {
				f.write(filepath.Join("testdata", "compose_manage", c.name), got)
			}
			if want := composeFixture(t, c.name); got != want {
				t.Errorf("card differs\n%s", got)
			}
		})
	}
}

func TestComposeManageReviewBinding(t *testing.T) {
	f := newComposeFake(t)
	tl := f.tool(ComposeAllowlist{})
	raw := f.args(`"action":"up","services":["web"]`)
	if _, err := tl.Run(context.Background(), raw); err == nil || !strings.Contains(err.Error(), "no current review") {
		t.Fatalf("Run without review = %v", err)
	}
	if _, err := tl.Review(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	if _, err := tl.Run(context.Background(), json.RawMessage(strings.Replace(string(raw), ",", ", ", 1))); err == nil || !strings.Contains(err.Error(), "no current review") {
		t.Fatalf("Run with different argument bytes = %v", err)
	}
	f.write(filepath.Join(f.bin, "reg-web"), `"sha256:`+strings.Repeat("9", 64)+`"`)
	if _, err := tl.Run(context.Background(), append(json.RawMessage(nil), raw...)); err == nil || !strings.Contains(err.Error(), "the compose plan changed since it was reviewed") {
		t.Fatalf("Run after drift = %v", err)
	}
	if _, err := tl.Run(context.Background(), raw); err == nil || !strings.Contains(err.Error(), "no current review") {
		t.Fatalf("second Run = %v (reviews must be single use)", err)
	}
	if strings.Contains(f.calls(), " up ") {
		t.Fatalf("compose up ran without a matching review:\n%s", f.calls())
	}
}

func failingUp(f *composeFake) {
	f.rule("0|compose * up *|1|up-bad|1")
	f.rule("1|compose * up *|0|up-ok|2")
	f.rule("1|compose * ps --all --format json|0|ps-unhealthy.json|")
	f.rule("2|compose * ps --all --format json|0|ps-healthy.json|")
}

func TestComposeManageStatelessRollback(t *testing.T) {
	f := newComposeFake(t)
	failingUp(f)
	_, res := reviewAndRun(t, f.tool(ComposeAllowlist{}), f.args(`"action":"up","services":["web"]`))
	if !res.Failed || !strings.Contains(res.FailDetail, "rolled back and verified") ||
		!strings.Contains(res.Output, "rolled back automatically to the journaled prior digest and verified healthy") {
		t.Fatalf("result = %+v", res)
	}
	want := fmt.Sprintf("compose --project-directory %s --env-file /dev/null -f - up -d --wait --wait-timeout 30 --no-deps -- web\n", f.real)
	if strings.Count(f.calls(), want) != 2 {
		t.Fatalf("apply and rollback argv missing\nwant %s\ncalls:\n%s", want, f.calls())
	}
	if img := overrideImage(f.upConfig("1"), "web"); img != "nginx@"+dWebOld {
		t.Fatalf("rollback image = %q", img)
	}
}

func TestComposeManageStatefulHaltAndNotify(t *testing.T) {
	f := newComposeFake(t)
	failingUp(f)
	card, res := reviewAndRun(t, f.tool(ComposeAllowlist{}), f.args(`"action":"up","services":["db"]`))
	if !card.Changes[0].Stateful || approval.EffectiveTier(card) != approval.Tier2 {
		t.Fatalf("card = %+v", card)
	}
	journals, _ := filepath.Glob(filepath.Join(f.home, ".cvkeharness", "compose-journal", "shop-*.rollback.json"))
	manual := shellJoin([]string{realComposeBinary(t, f), "compose", "--project-directory", f.real, "-f", filepath.Join(f.real, "compose.yaml"),
		"-f", journals[0], "up", "-d", "--wait", "--wait-timeout", "30", "--no-deps", "--", "db"})
	if !res.Failed || !strings.Contains(res.FailDetail, "halted without rollback: db") || !strings.Contains(res.Output, "HALTED, not rolled back") ||
		!strings.Contains(res.Output, "manual rollback: "+manual) || !strings.Contains(res.Output, "prior digest: postgres@"+dDBOld) {
		t.Fatalf("result = %+v", res)
	}
	if strings.Count(f.calls(), " up ") != 1 {
		t.Fatalf("a stateful service was rolled back:\n%s", f.calls())
	}
}

func TestComposeManageRollbackStatefulOptIn(t *testing.T) {
	f := newComposeFake(t)
	failingUp(f)
	card, res := reviewAndRun(t, f.tool(ComposeAllowlist{}), f.args(`"action":"up","services":["db"],"rollback_stateful":true`))
	if card.Reversibility != approval.Recoverable || !card.Changes[0].Stateful {
		t.Fatalf("card = %+v", card)
	}
	if !res.Failed || !strings.Contains(res.FailDetail, "rolled back and verified") || strings.Contains(res.Output, "HALTED") {
		t.Fatalf("result = %+v", res)
	}
	if img := overrideImage(f.upConfig("1"), "db"); img != "postgres@"+dDBOld {
		t.Fatalf("rollback image = %q", img)
	}
}

func TestComposeManageRestartAndStop(t *testing.T) {
	f := newComposeFake(t)
	f.rule("*|compose * restart -- web|0|up-ok|")
	_, res := reviewAndRun(t, f.tool(ComposeAllowlist{}), f.args(`"action":"restart","services":["web"]`))
	if res.Failed || !strings.Contains(res.Output, "verified") {
		t.Fatalf("restart = %+v", res)
	}
	f.rule("0|compose * stop|0|stop-ok|1")
	f.rule("1|compose * ps --all --format json|0|ps-stopped.json|")
	_, res = reviewAndRun(t, f.tool(ComposeAllowlist{}), f.args(`"action":"stop"`))
	if res.Failed || !strings.Contains(f.calls(), "--env-file /dev/null -f - stop\n") {
		t.Fatalf("stop = %+v\n%s", res, f.calls())
	}
	f.write(filepath.Join(f.bin, "phase"), "0")
	f.rule("0|compose * stop -- web|0|stop-ok|")
	if _, res = reviewAndRun(t, f.tool(ComposeAllowlist{}), f.args(`"action":"stop","services":["web"]`)); !res.Failed || !strings.Contains(res.FailDetail, "web is still running") {
		t.Fatalf("unverified stop = %+v", res)
	}
}

func TestComposeManagePlanRunsNothing(t *testing.T) {
	f := newComposeFake(t)
	res, err := f.tool(ComposeAllowlist{}).Run(context.Background(), f.args(`"action":"plan"`))
	if err != nil || res.Failed || !strings.Contains(res.Output, "- db: update postgres@"+dDBOld+" -> postgres@"+dDBNew+" [stateful") {
		t.Fatalf("plan = %+v, %v", res, err)
	}
	if strings.Contains(f.calls(), " up ") {
		t.Fatal("plan ran compose up")
	}
}

// psWith writes a compose ps answer: one container per "service=image=state"
// item (the IDs the other fake rules know).
func (f *composeFake) psWith(name string, items ...string) {
	var lines []string
	for _, it := range items {
		parts := strings.Split(it, "=")
		id := map[string]string{"web": "c0ffee00web1", "db": "c0ffee000db1"}[parts[0]]
		health := map[bool]string{true: "healthy"}[parts[2] == "running"]
		lines = append(lines, fmt.Sprintf(`{"ID":%q,"Service":%q,"Image":%q,"State":%q,"Health":%q}`, id, parts[0], parts[1], parts[2], health))
	}
	f.write(filepath.Join(f.bin, name), strings.Join(lines, "\n")+"\n")
}

// Compensation runs on its own bounded context: a deadline that ends the
// apply does not leave a stateless service on the failed deployment (Q1).
func TestComposeManageRollbackAfterTheCallTimedOut(t *testing.T) {
	f := newComposeFake(t)
	f.rule("0|compose * up *|0|sleep5|1")
	f.rule("1|compose * up *|0|up-ok|2")
	f.rule("1|compose * ps --all --format json|0|ps-unhealthy.json|")
	f.rule("2|compose * ps --all --format json|0|ps-healthy.json|")
	tl := f.tool(ComposeAllowlist{})
	raw := f.args(`"action":"up","services":["web"]`)
	if _, err := tl.Review(t.Context(), raw); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	res, err := tl.Run(ctx, raw)
	if err != nil || !res.Failed || !strings.Contains(res.FailDetail, "rolled back and verified") {
		t.Fatalf("Run = %+v, %v", res, err)
	}
	if img := overrideImage(f.upConfig("1"), "web"); img != "nginx@"+dWebOld {
		t.Fatalf("rollback image = %q", img)
	}
}

// A container the failed update created is removed (volumes kept), one it
// started is stopped again.
func TestComposeManageUndoesCreatesAndStarts(t *testing.T) {
	t.Run("create", func(t *testing.T) {
		f := newComposeFake(t)
		f.psWith("ps-before.json", "db=postgres:16=running")
		f.psWith("ps-after.json", "db=postgres:16=running", "web=nginx@"+dWebNew+"=running")
		f.rule("0|compose * ps --all --format json|0|ps-before.json|")
		f.rule("0|compose * up *|1|up-bad|1")
		f.rule("1|compose * ps --all --format json|0|ps-after.json|")
		f.rule("1|compose * rm --stop --force -- web|0|stop-ok|2")
		f.rule("2|compose * ps --all --format json|0|ps-before.json|")
		card, res := reviewAndRun(t, f.tool(ComposeAllowlist{}), f.args(`"action":"up","services":["web"]`))
		if card.Changes[0].Action != "create" || !res.Failed || !strings.Contains(res.FailDetail, "rolled back and verified") ||
			!strings.Contains(res.Output, "removed the containers this update created (volumes kept): web") {
			t.Fatalf("card %+v\nresult %+v", card.Changes, res)
		}
		if strings.Contains(f.calls(), " -v") {
			t.Fatal("volumes were removed")
		}
	})
	t.Run("start", func(t *testing.T) {
		f := newComposeFake(t)
		f.write(filepath.Join(f.bin, "reg-web"), `"`+dWebOld+`"`+"\n")
		f.psWith("ps-before.json", "db=postgres:16=running", "web=nginx@"+dWebOld+"=exited")
		f.psWith("ps-after.json", "db=postgres:16=running", "web=nginx@"+dWebOld+"=running")
		f.rule("0|compose * ps --all --format json|0|ps-before.json|")
		f.rule("0|compose * up *|1|up-bad|1")
		f.rule("1|image inspect --format {{json .RepoDigests}} -- " + idWeb + "|0|rd-web|")
		f.rule("1|compose * ps --all --format json|0|ps-after.json|")
		f.rule("1|compose * stop -- web|0|stop-ok|2")
		f.rule("2|compose * ps --all --format json|0|ps-before.json|")
		card, res := reviewAndRun(t, f.tool(ComposeAllowlist{}), f.args(`"action":"up","services":["web"]`))
		if card.Changes[0].Action != "start" || !res.Failed || !strings.Contains(res.Output, "stopped the containers this update started: web") {
			t.Fatalf("card %+v\nresult %+v", card.Changes, res)
		}
	})
}

// Verification compares the image the container really runs, not the
// reference compose was handed.
func TestComposeManageVerifiesTheRunningDigest(t *testing.T) {
	f := newComposeFake(t)
	f.rule("1|image inspect --format {{json .RepoDigests}} -- " + idWeb + "|0|rd-web|")
	f.psWith("ps-claims-new.json", "db=postgres:16=running", "web=nginx:1.27=running")
	f.rule("1|compose * ps --all --format json|0|ps-claims-new.json|")
	_, res := reviewAndRun(t, f.tool(ComposeAllowlist{}), f.args(`"action":"up","services":["web"]`))
	if !res.Failed || !strings.Contains(res.FailDetail, "web does not run the expected image "+dWebNew) ||
		!strings.Contains(res.Output, "web: still runs its prior digest; nothing to roll back") {
		t.Fatalf("result = %+v", res)
	}
}

// Pinning a tag-deployed container by its unchanged digest recreates it:
// the card says so as an explicit adoption step.
func TestComposeManageAdoptionIsExplicit(t *testing.T) {
	f := newComposeFake(t)
	f.write(filepath.Join(f.bin, "reg-db"), `"`+dDBOld+`"`+"\n")
	card, err := f.tool(ComposeAllowlist{}).Review(t.Context(), f.args(`"action":"up","services":["db"]`))
	if err != nil {
		t.Fatal(err)
	}
	ch := card.Changes[0]
	if ch.Action != "adopt" || ch.Stateful || !strings.Contains(ch.After, "recreated (restarted) on the same image, now pinned as postgres@"+dDBOld) ||
		!strings.Contains(card.Summary, "Adopting db: it runs this image under a tag, and pinning it by digest recreates (restarts) the container; its writable volumes pgdata are kept") ||
		!strings.Contains(card.Undo, "An adopted container stays recreated") {
		t.Fatalf("card = %+v", card)
	}
}

// The tool's own structured summary is not third-party text.
func TestComposeManageTaintsOnlyComposeOutput(t *testing.T) {
	f := newComposeFake(t)
	res, err := f.tool(ComposeAllowlist{}).Run(t.Context(), f.args(`"action":"plan"`))
	if err != nil || res.Taint != "" {
		t.Fatalf("plan = %+v, %v", res, err)
	}
	_, res = reviewAndRun(t, f.tool(ComposeAllowlist{}), f.args(`"action":"up","services":["web"]`))
	if res.Taint != "compose_manage:shop" {
		t.Fatalf("up with compose output = %+v", res)
	}
}
