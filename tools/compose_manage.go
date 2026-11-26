package tools

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/internal/safefs"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/securitypolicy"
)

const (
	composeManageName = "compose_manage"
	composeSpecCap    = 512 << 10 // resolved spec cap (plan 2.5)
	composeReviewTTL  = 15 * time.Minute
	composeReadTO     = 30 * time.Second
)

var (
	errComposeRefused = errors.New("unsafe compose specification")
	composeName       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	composeProject    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	composeImage      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$`)
	composeDigest     = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	composeFiles      = []string{"compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"}
	// A bind source at, beneath or above a tree exposes the host; one at or
	// above a root (so also "/") exposes every user's home.
	composeTrees      = []string{"/etc", "/private/etc", "/proc", "/sys", "/dev", "/root", "/boot", "/run", "/var/run", "/private/var/run"}
	composeRoots      = []string{"/home", "/Users"}
	composeSockets    = []string{"docker.sock", "podman.sock", "containerd.sock", "crio.sock", "cri-dockerd.sock"}
	composeCaps       = []string{"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "NET_ADMIN", "DAC_READ_SEARCH", "SYS_RAWIO", "SYS_BOOT", "BPF", "MAC_ADMIN"}
	composeUnconfined = []string{"seccomp=unconfined", "apparmor=unconfined", "no-new-privileges=false", "label=disable", "systempaths=unconfined"}
)

// ComposeAllowlist names the exact items an operator lets past the safety
// gate; the recommended policy list ID is given per field.
type ComposeAllowlist struct {
	Privileged     []string // compose.allow_privileged: services allowed privileged: true or a confinement-disabling security_opt
	HostNamespaces []string // compose.allow_host_namespaces: services allowed pid/network_mode/ipc/userns_mode/uts/cgroup: host
	CapAdd         []string // compose.allow_cap_add: capability names (without CAP_) allowed in cap_add
	HostMounts     []string // compose.allow_host_mounts: exact host paths allowed as bind, volume-device or secret/config sources
	Devices        []string // compose.allow_devices: exact host device paths allowed in devices
}

// ComposeManageConfig configures compose_manage.
type ComposeManageConfig struct {
	Policy      securitypolicy.EffectivePolicy // supplies limits.output_bytes
	Authority   authority.Authority            // supplies live allowlists when set
	Home        string                         // anchors the protected set; default os.UserHomeDir
	Protected   *protected.Set                 // default protected.New(Home)
	StateDir    string                         // harness state, never mountable; default Home/.cvkeharness
	JournalDir  string                         // private dir for digest journals; default StateDir/compose-journal
	Host        string                         // Effect Card host; default os.Hostname()
	OutputBytes int                            // default Policy limits.output_bytes
	WaitTimeout time.Duration                  // up --wait-timeout; default 120s, clamped to [5s, 10m]
	TrustedPath []string                       // where docker is found, and the child PATH; default proc.TrustedPath()
	Env         proc.EnvOptions                // Tier B passthrough (DOCKER_HOST, DOCKER_CONTEXT, ...)
	GOOS        string                         // default runtime.GOOS
	Allow       ComposeAllowlist
}

func composeAllowlist(p securitypolicy.EffectivePolicy) ComposeAllowlist {
	return ComposeAllowlist{
		Privileged: p.List(securitypolicy.ListComposePrivileged), HostNamespaces: p.List(securitypolicy.ListComposeHostNamespaces),
		CapAdd: p.List(securitypolicy.ListComposeCapAdd), HostMounts: p.List(securitypolicy.ListComposeHostMounts),
		Devices: p.List(securitypolicy.ListComposeDevices),
	}
}

type composeManageArgs struct {
	Action           string   `json:"action"`
	ProjectDir       string   `json:"project_dir"`
	File             string   `json:"file,omitempty"`
	Services         []string `json:"services,omitempty"`
	RollbackStateful bool     `json:"rollback_stateful,omitempty"`
}

type composeManageTool struct {
	*readEnv                   // home, protected set, safefs, output cap, trusted PATH, GOOS
	stateDir, journalDir, host string
	envOpts                    proc.EnvOptions
	wait                       time.Duration
	allow                      func() ComposeAllowlist
	planReviews
	apply chan struct{}
}

var (
	_ Tool       = (*composeManageTool)(nil)
	_ Reviewer   = (*composeManageTool)(nil)
	_ Prechecker = (*composeManageTool)(nil)
)

// NewComposeManage builds compose_manage: Docker Compose v2 through fixed
// argv, gated on the resolved spec, with digest-pinned updates, a journal of
// prior digests, automatic rollback of stateless services and
// halt-and-notify for stateful ones.
func NewComposeManage(cfg ComposeManageConfig) (Tool, error) {
	out := cmp.Or(cfg.OutputBytes, cfg.Policy.Int(securitypolicy.SettingMaxOutputBytes))
	tp := cfg.TrustedPath
	if len(tp) == 0 {
		tp = proc.TrustedPath()
	}
	env, err := newReadEnv(ReadConfig{Home: cfg.Home, WorkDir: cfg.Home, Protected: cfg.Protected, OutputBytes: out, TrustedPath: tp, GOOS: cfg.GOOS})
	if err != nil {
		return nil, fmt.Errorf("compose_manage: %w", err)
	}
	allow := func() ComposeAllowlist { return cfg.Allow }
	if cfg.Authority != nil {
		allow = func() ComposeAllowlist { return composeAllowlist(cfg.Authority.Policy()) }
	}
	h, _ := os.Hostname()
	t := &composeManageTool{readEnv: env, stateDir: cmp.Or(cfg.StateDir, filepath.Join(env.home, ".cvkeharness")),
		host: cmp.Or(strings.TrimSpace(cfg.Host), strings.TrimSpace(h), "localhost"), envOpts: cfg.Env, allow: allow,
		wait:  min(max(cmp.Or(cfg.WaitTimeout, 120*time.Second), 5*time.Second), 10*time.Minute).Truncate(time.Second),
		apply: make(chan struct{}, 1)}
	t.journalDir = cmp.Or(cfg.JournalDir, filepath.Join(t.stateDir, "compose-journal"))
	if real, err := filepath.EvalSymlinks(t.stateDir); err == nil {
		t.stateDir = real // compared with resolved project and mount paths
	}
	if !filepath.IsAbs(t.stateDir) || !filepath.IsAbs(t.journalDir) {
		return nil, errors.New("compose_manage: state and journal directories must be absolute")
	}
	return t, nil
}

func (*composeManageTool) LocalReadOnly() bool { return false }

func (*composeManageTool) Name() string { return composeManageName }

func (*composeManageTool) Description() string {
	return "Manage a Docker Compose v2 project. plan shows what up would change; up applies the compose file " +
		"with every image pinned to its sha256 digest, waits for health, and rolls stateless services back " +
		"automatically on failure (services with writable volumes halt and report unless rollback_stateful is " +
		"true); restart restarts named services; stop stops services. Privileged containers, host namespaces, " +
		"dangerous capabilities, devices, unconfined security options and host-critical mounts are refused " +
		"unless the operator allowlisted them. Local build: contexts are not supported."
}

func (*composeManageTool) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["action","project_dir"],"properties":{` +
		`"action":{"type":"string","enum":["plan","up","restart","stop"]},` +
		`"project_dir":{"type":"string","description":"Absolute directory containing the compose file."},` +
		`"file":{"type":"string","description":"Compose file name inside project_dir; default compose.yaml, compose.yml, docker-compose.yaml or docker-compose.yml."},` +
		`"services":{"type":"array","maxItems":64,"items":{"type":"string"},"description":"Services to act on (required for restart); default all."},` +
		`"rollback_stateful":{"type":"boolean","description":"up: also roll back services with writable volumes if the update fails (default false)."}}}`)
}

func composeRefusal(target, reason string, cause error) error {
	return &RefusalError{Tool: composeManageName, Target: target, Reason: reason, Cause: cause}
}

func (t *composeManageTool) parse(raw json.RawMessage) (composeManageArgs, error) {
	var a composeManageArgs
	if t == nil || t.readEnv.ready() != nil {
		return a, errNotConstructed
	}
	if err := decodeReadArgs(raw, &a); err != nil {
		return a, err
	}
	switch {
	case !slices.Contains([]string{"plan", "up", "restart", "stop"}, a.Action):
		return a, errors.New("action must be plan, up, restart or stop")
	case a.RollbackStateful && a.Action != "up" && a.Action != "plan":
		return a, errors.New("rollback_stateful is only valid with action up or plan")
	case a.Action == "restart" && len(a.Services) == 0:
		return a, errors.New("restart needs services")
	case len(a.Services) > 64:
		return a, errors.New("at most 64 services")
	case a.File != "" && !composeName.MatchString(a.File):
		return a, fmt.Errorf("invalid compose file name %q: give one file name inside project_dir", a.File)
	case !filepath.IsAbs(a.ProjectDir) || len(a.ProjectDir) > 4096 || strings.ContainsFunc(a.ProjectDir, func(r rune) bool { return r < 0x20 || r == 0x7f }):
		return a, fmt.Errorf("project_dir %q must be an absolute path without control characters", a.ProjectDir)
	}
	for i, s := range a.Services {
		if !composeName.MatchString(s) || slices.Contains(a.Services[:i], s) {
			return a, fmt.Errorf("invalid or duplicate service name %q", s)
		}
	}
	return a, nil
}

// Effects declares a container change per named service (or the project)
// plus, for up, the registry traffic of digest resolution and pulls. plan
// reads the engine through its credentialed socket and asks registries for
// digests: declared as such, never DryRun or Confined.
func (t *composeManageTool) Effects(raw json.RawMessage) ([]securitypolicy.Effect, error) {
	a, err := t.parse(raw)
	if err != nil {
		return nil, err
	}
	project := filepath.Base(filepath.Clean(a.ProjectDir))
	return composeEffects(a.Action, project, a.Services), nil
}

func composeEffects(action, project string, services []string) []securitypolicy.Effect {
	net := securitypolicy.Effect{Setting: securitypolicy.SettingNetworkAccess,
		Detail: "resolve image digests from their registries and pull the pinned images"}
	if action == "plan" {
		return []securitypolicy.Effect{{Setting: securitypolicy.SettingReadCommands, Target: project,
			Detail: "resolve the compose spec and read container state through the container engine socket"}, net}
	}
	var eff []securitypolicy.Effect
	if len(services) == 0 {
		eff = append(eff, securitypolicy.Effect{Setting: securitypolicy.SettingContainerChanges, Target: project, Detail: action + " project services"})
	}
	for _, service := range services {
		eff = append(eff, securitypolicy.Effect{Setting: securitypolicy.SettingContainerChanges, Target: project + "/" + service, Detail: action + " service"})
	}
	if action == "up" {
		eff = append(eff, net)
	}
	return eff
}

type composeFileRef struct {
	File string `json:"file"`
}

// composeSpec is what the tool reads of `docker compose config --format
// json`; environment values (which may come from .env) are never decoded.
type composeSpec struct {
	Name     string                    `json:"name"`
	Services map[string]composeService `json:"services"`
	Volumes  map[string]struct {
		DriverOpts map[string]string `json:"driver_opts"`
	} `json:"volumes"`
	Secrets map[string]composeFileRef `json:"secrets"`
	Configs map[string]composeFileRef `json:"configs"`
}

type composeService struct {
	Image, PID, IPC, UTS, Cgroup string
	VolumesFrom                  []string          `json:"volumes_from"`
	Sysctls                      json.RawMessage   `json:"sysctls"`
	CgroupParent                 string            `json:"cgroup_parent"`
	NetworkMode                  string            `json:"network_mode"`
	UsernsMode                   string            `json:"userns_mode"`
	Build                        json.RawMessage   `json:"build"`
	Privileged                   bool              `json:"privileged"`
	CapAdd                       []string          `json:"cap_add"`
	Devices                      []json.RawMessage `json:"devices"`
	SecurityOpt                  []string          `json:"security_opt"`
	Volumes                      []struct {
		Type, Source string
		ReadOnly     bool `json:"read_only"`
	} `json:"volumes"`
	Healthcheck *struct {
		Test    []string `json:"test"`
		Disable bool     `json:"disable"`
	} `json:"healthcheck"`
}

// composeServicePlan is one service's part of the plan; the exported fields
// are bound into the plan digest.
type composeServicePlan struct {
	Name        string
	State       string
	ContainerID string
	Action      string // create, update, recreate, start, restart, stop, unchanged
	Prior       string // repo@sha256 the container runs ("" if none or unknown)
	Target      string // repo@sha256 compose will run (up, plan)
	Changing    bool   // the image digest changes
	Stateful    bool   // changing, with a writable named volume or bind mount
	Writable    []string
	health      bool
}

type composePlan struct {
	a                       composeManageArgs
	bin, dir, file, project string
	spec                    composeSpec
	targets                 []string
	services                []composeServicePlan
	configHash, digest      [sha256.Size]byte
	config                  []byte
}

// compose builds `docker compose --project-directory D -f F [-f extra] args`.
func (p *composePlan) compose(extra string, args ...string) []string {
	argv := []string{p.bin, "compose", "--project-directory", p.dir, "-f", p.file}
	if extra != "" {
		argv = append(argv, "-f", extra)
	}
	return append(argv, args...)
}

// resolvedCompose uses the exact config the plan hashed and safety-checked.
func (p *composePlan) resolvedCompose(extra string, args ...string) []string {
	argv := p.compose(extra, args...)
	argv[5] = "-"
	return append(append(slices.Clone(argv[:4]), "--env-file", os.DevNull), argv[4:]...)
}

func (p *composePlan) affected() []composeServicePlan {
	return slices.DeleteFunc(slices.Clone(p.services), func(s composeServicePlan) bool { return s.Action == "unchanged" })
}

// load validates the arguments, opens the project through safefs, resolves
// the spec with compose itself and applies the safety gate. Precheck, Review
// and Run all start here, so the gate is identical in each.
func (t *composeManageTool) load(ctx context.Context, raw json.RawMessage) (*composePlan, error) {
	a, err := t.parse(raw)
	if err != nil {
		return nil, err
	}
	p := &composePlan{a: a}
	openErr := func(target string, err error) error {
		if errors.Is(err, safefs.ErrProtected) || errors.Is(err, safefs.ErrSymlink) || errors.Is(err, safefs.ErrHardLink) {
			return composeRefusal(target, err.Error(), err)
		}
		return fmt.Errorf("compose_manage: %s: %w", target, err)
	}
	if t.goos != "linux" && t.goos != "darwin" {
		return nil, composeRefusal(a.ProjectDir, "compose_manage supports Linux and macOS hosts only, not "+t.goos, errors.ErrUnsupported)
	}
	if reason, denied := t.set.Denied(a.ProjectDir); denied {
		return nil, composeRefusal(a.ProjectDir, "project_dir is a "+reason, safefs.ErrProtected)
	}
	dir, err := t.fs.OpenDir(a.ProjectDir)
	if err != nil {
		return nil, openErr(a.ProjectDir, err)
	}
	defer dir.Close()
	if p.dir = dir.RealPath(); p.dir == "/" || pathWithin(p.dir, t.stateDir) {
		return nil, composeRefusal(p.dir, "project_dir is the root or inside the harness state directory", errComposeRefused)
	}
	names := composeFiles
	if a.File != "" {
		names = []string{a.File}
	}
	for _, name := range names {
		if f, err := dir.OpenFile(name); err == nil {
			p.file = f.RealPath()
			f.Close()
			break
		} else if a.File != "" || !errors.Is(err, os.ErrNotExist) {
			return nil, openErr(name, err)
		}
	}
	if p.file == "" {
		return nil, fmt.Errorf("compose_manage: no %s in %s", strings.Join(names, ", "), p.dir)
	}
	if p.bin, err = t.trustedBinary("docker"); err != nil {
		return nil, composeRefusal("docker", err.Error(), errors.ErrUnsupported)
	}
	pr, err := t.docker(ctx, composeReadTO, composeSpecCap+1, p.compose("", "config", "--format", "json")...)
	switch {
	case err != nil:
		return nil, err
	case pr.ExitCode() != 0 && bytes.Contains(pr.Stderr, []byte("'compose' is not a docker command")):
		return nil, composeRefusal("docker compose", "this host has no docker compose v2 plugin", errors.ErrUnsupported)
	case pr.StdoutTruncated || len(pr.Stdout) > composeSpecCap:
		return nil, composeRefusal(p.file, "the resolved compose spec is larger than 512 KB", errComposeRefused)
	case pr.ExitCode() != 0:
		return nil, fmt.Errorf("compose_manage: docker compose config failed (exit %d): %s", pr.ExitCode(), clipHead(secrets.Mask(string(pr.Stderr)), 1024))
	case json.Unmarshal(pr.Stdout, &p.spec) != nil || !composeProject.MatchString(p.spec.Name) || len(p.spec.Services) == 0:
		return nil, fmt.Errorf("compose_manage: the resolved spec is not valid JSON with a project name and services")
	}
	p.config = pr.Stdout
	p.configHash, p.project, p.targets = sha256.Sum256(p.config), p.spec.Name, slices.Sorted(maps.Keys(p.spec.Services))
	if len(a.Services) > 0 {
		p.targets = slices.Sorted(slices.Values(a.Services))
	}
	for _, s := range a.Services {
		if _, ok := p.spec.Services[s]; !ok {
			return nil, fmt.Errorf("compose_manage: project %s has no service %q", p.project, s)
		}
	}
	return p, t.gate(p)
}

// gate refuses every unsafe item of the resolved spec that is not on the
// operator allowlist, naming the service (volume, secret, config) and field.
func (t *composeManageTool) gate(p *composePlan) error {
	allow := t.allow()
	var bad []string
	flag := func(ok bool, format string, args ...any) {
		if !ok {
			bad = append(bad, fmt.Sprintf(format, args...))
		}
	}
	host := func(owner, field, src string) {
		flag(!t.hostCritical(src) || slices.Contains(allow.HostMounts, filepath.Clean(src)), "%s: %s mounts host path %s", owner, field, src)
	}
	for _, name := range slices.Sorted(maps.Keys(p.spec.Services)) {
		s, owner := p.spec.Services[name], "service "+name
		if !composeName.MatchString(name) {
			bad = append(bad, fmt.Sprintf("service %q: invalid service name", name))
			continue
		}
		flag(len(s.VolumesFrom) == 0, "%s: volumes_from is unsupported because inherited mounts cannot be reviewed", owner)
		flag(len(s.Sysctls) == 0 || string(s.Sysctls) == "null" || string(s.Sysctls) == "{}" || string(s.Sysctls) == "[]" || slices.Contains(allow.HostNamespaces, name), "%s: sysctls require a host namespace allowlist entry", owner)
		flag(s.CgroupParent == "" || slices.Contains(allow.HostNamespaces, name), "%s: cgroup_parent requires a host namespace allowlist entry", owner)
		flag(!s.Privileged || slices.Contains(allow.Privileged, name), "%s: privileged: true", owner)
		for _, ns := range [][2]string{{"pid", s.PID}, {"network_mode", s.NetworkMode}, {"ipc", s.IPC}, {"userns_mode", s.UsernsMode}, {"uts", s.UTS}, {"cgroup", s.Cgroup}} {
			flag(!strings.EqualFold(strings.TrimSpace(ns[1]), "host") || slices.Contains(allow.HostNamespaces, name), "%s: %s: host", owner, ns[0])
		}
		for _, c := range s.CapAdd {
			c = strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(c)), "CAP_")
			flag(!slices.Contains(composeCaps, c) || slices.Contains(allow.CapAdd, c), "%s: cap_add %s", owner, c)
		}
		for _, d := range s.Devices {
			var obj struct{ Source string }
			src := string(d)
			if json.Unmarshal(d, &src) == nil {
				src, _, _ = strings.Cut(src, ":")
			} else if json.Unmarshal(d, &obj) == nil && obj.Source != "" {
				src = obj.Source
			}
			flag(slices.Contains(allow.Devices, src), "%s: devices %s", owner, src)
		}
		for _, o := range s.SecurityOpt {
			n := strings.ToLower(strings.Replace(strings.TrimSpace(o), ":", "=", 1))
			flag(!slices.Contains(composeUnconfined, n) || slices.Contains(allow.Privileged, name), "%s: security_opt %s disables confinement", owner, o)
		}
		for _, v := range s.Volumes {
			if v.Type == "bind" || (v.Type == "" && filepath.IsAbs(v.Source)) {
				host(owner, "volumes", v.Source)
			}
		}
		if (p.a.Action == "up" || p.a.Action == "plan") && slices.Contains(p.targets, name) {
			b := bytes.TrimSpace(s.Build)
			flag(len(b) == 0 || string(b) == "null", "%s: build: local build contexts are not supported in v2.0; build and push the image, then reference it by tag or digest", owner)
			flag(len(b) > 0 || composeImage.MatchString(s.Image), "%s: image %q is missing or not a plain image reference", owner, s.Image)
		}
	}
	for name, v := range p.spec.Volumes {
		if d := v.DriverOpts["device"]; filepath.IsAbs(d) {
			host("volume "+name, "driver_opts.device", d)
		}
	}
	for kind, refs := range map[string]map[string]composeFileRef{"secret": p.spec.Secrets, "config": p.spec.Configs} {
		for name, v := range refs {
			if v.File != "" {
				host(kind+" "+name, "file", v.File)
			}
		}
	}
	if len(bad) == 0 {
		return nil
	}
	slices.Sort(bad)
	return composeRefusal(p.project, "the resolved compose spec is unsafe: "+strings.Join(bad, "; ")+
		" (an operator can allowlist exact items in the compose_manage configuration)", errComposeRefused)
}

// hostCritical reports a host path whose mount would expose the host: the
// root, system trees, engine sockets, user homes, the harness state, or
// anything the protected set denies or contains. Symlinks are resolved too.
func (t *composeManageTool) hostCritical(src string) bool {
	if !filepath.IsAbs(src) {
		return true
	}
	paths := []string{filepath.Clean(src)}
	if real, err := filepath.EvalSymlinks(src); err == nil {
		paths = append(paths, real)
	}
	for _, p := range paths {
		if _, denied := t.set.Denied(p); denied || t.set.Overlaps(p) || slices.Contains(composeSockets, filepath.Base(p)) ||
			slices.ContainsFunc(append([]string{t.stateDir}, composeTrees...), func(c string) bool { return pathWithin(p, c) || pathWithin(c, p) }) ||
			slices.ContainsFunc(composeRoots, func(c string) bool { return pathWithin(c, p) }) {
			return true
		}
	}
	return false
}

// pathWithin reports whether p is base or lies beneath it.
func pathWithin(p, base string) bool {
	rel, err := filepath.Rel(filepath.Clean(base), filepath.Clean(p))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// plan resolves what the action does to each target service and the digest
// that binds Review to Run.
func (t *composeManageTool) plan(ctx context.Context, raw json.RawMessage) (*composePlan, error) {
	p, err := t.load(ctx, raw)
	if err != nil {
		return nil, err
	}
	states, err := t.states(ctx, p)
	if err != nil {
		return nil, err
	}
	resolved := map[string]string{}
	for _, name := range p.targets {
		svc, cur, hc := p.spec.Services[name], states[name], p.spec.Services[name].Healthcheck
		sp := composeServicePlan{Name: name, Prior: cur.prior, State: cur.State, ContainerID: cur.ID, health: hc != nil && !hc.Disable && len(hc.Test) > 0 && !strings.EqualFold(hc.Test[0], "NONE")}
		for _, v := range svc.Volumes {
			if (v.Type == "volume" || v.Type == "bind") && !v.ReadOnly {
				sp.Writable = append(sp.Writable, cmp.Or(v.Source, "anonymous volume"))
			}
		}
		running := cur.State == "running" || cur.State == "restarting"
		switch p.a.Action {
		case "stop":
			sp.Action = map[bool]string{true: "stop", false: "unchanged"}[running]
		case "restart":
			sp.Action = "restart"
		default:
			if _, ok := resolved[svc.Image]; !ok {
				if resolved[svc.Image], err = t.resolveDigest(ctx, p.bin, svc.Image); err != nil {
					return nil, err
				}
			}
			sp.Target = resolved[svc.Image]
			sp.Changing = cur.ID != "" && digestOf(sp.Prior) != digestOf(sp.Target)
			sp.Stateful = sp.Changing && len(sp.Writable) > 0
			if cur.ID != "" {
				if err := t.checkComposeConfig(ctx, p, name, cur); err != nil {
					return nil, err
				}
			}
			switch {
			case cur.ID == "":
				sp.Action = "create"
			case sp.Changing:
				sp.Action = "update"
			case cur.Image != sp.Target:
				sp.Action = "recreate" // same digest, now pinned: compose recreates the container
			case !running:
				sp.Action = "start"
			default:
				sp.Action = "unchanged"
			}
		}
		p.services = append(p.services, sp)
	}
	b, _ := json.Marshal([]any{p.a, p.bin, p.dir, p.file, p.project, p.configHash, p.services})
	p.digest = sha256.Sum256(b)
	return p, nil
}

// Compare the running container against the reviewed spec with its current
// image reference substituted. This isolates non-image configuration drift.
func (t *composeManageTool) checkComposeConfig(ctx context.Context, p *composePlan, service string, cur composeState) error {
	refuse := func(reason string) error {
		return composeRefusal(p.project+"/"+service, reason+"; only image changes can be applied by this tool", errComposeRefused)
	}
	if !composeImage.MatchString(cur.Image) {
		return refuse("cannot verify the current container configuration")
	}
	prior, err := t.docker(ctx, composeReadTO, 4096, p.bin, "inspect", "--format", `{{index .Config.Labels "com.docker.compose.config-hash"}}`, "--", cur.ID)
	if err != nil || prior.ExitCode() != 0 || !composeDigest.MatchString("sha256:"+strings.TrimSpace(string(prior.Stdout))) {
		return refuse("cannot verify the current container configuration")
	}
	config := p.config
	if cur.Image != p.spec.Services[service].Image {
		config, err = composeConfigWithImage(config, service, cur.Image)
		if err != nil {
			return refuse("cannot compare the current config with the reviewed spec")
		}
	}
	desired, err := t.dockerInput(ctx, composeReadTO, 4096, config, p.resolvedCompose("", "config", "--hash", service)...)
	if err != nil || desired.ExitCode() != 0 || strings.TrimSpace(string(desired.Stdout)) != service+" "+strings.TrimSpace(string(prior.Stdout)) {
		return refuse("the resolved non-image service configuration changed or its hash could not be verified")
	}
	return nil
}

func composeConfigWithImage(config []byte, service, image string) ([]byte, error) {
	var spec, services, target map[string]json.RawMessage
	if err := json.Unmarshal(config, &spec); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(spec["services"], &services); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(services[service], &target); err != nil {
		return nil, err
	}
	target["image"], _ = json.Marshal(image)
	services[service], _ = json.Marshal(target)
	spec["services"], _ = json.Marshal(services)
	return json.Marshal(spec)
}

type composeState struct {
	ID, Service, Image, State, Health string
	prior                             string
}

// states reads `docker compose ps --all --format json` (NDJSON or an array)
// and the digest each container runs: docker inspect gives the image ID,
// whose RepoDigests give repo@sha256.
func (t *composeManageTool) states(ctx context.Context, p *composePlan) (map[string]composeState, error) {
	pr, err := t.dockerInput(ctx, composeReadTO, composeSpecCap, p.config, p.resolvedCompose("", "ps", "--all", "--format", "json")...)
	if err == nil && pr.ExitCode() != 0 {
		err = fmt.Errorf("compose_manage: docker compose ps failed (exit %d): %s", pr.ExitCode(), clipHead(secrets.Mask(string(pr.Stderr)), 1024))
	}
	if err != nil {
		return nil, err
	}
	m := map[string]composeState{}
	for dec := json.NewDecoder(bytes.NewReader(pr.Stdout)); dec.More(); {
		var raw json.RawMessage
		var list []composeState
		if err := dec.Decode(&raw); err != nil || (json.Unmarshal(raw, &list) != nil && json.Unmarshal(append(append([]byte{'['}, raw...), ']'), &list) != nil) {
			return nil, fmt.Errorf("compose_manage: unexpected docker compose ps output: %v", err)
		}
		for _, c := range list {
			if prev, seen := m[c.Service]; composeName.MatchString(c.ID) && (!seen || prev.State != "running") {
				m[c.Service] = c
			}
		}
	}
	for svc, c := range m {
		if c.prior = c.Image; digestOf(c.Image) == "" {
			c.prior = ""
			if pr, err := t.docker(ctx, composeReadTO, 4096, p.bin, "inspect", "--format", "{{.Image}}", "--", c.ID); err == nil && pr.ExitCode() == 0 {
				if img := strings.TrimSpace(string(pr.Stdout)); composeDigest.MatchString(img) {
					c.prior = t.repoDigest(ctx, p.bin, img, p.spec.Services[svc].Image)
				}
			}
		}
		m[svc] = c
	}
	return m, nil
}

// repoDigest returns a local image's repo@sha256 RepoDigests entry,
// preferring the repository of want.
func (t *composeManageTool) repoDigest(ctx context.Context, bin, image, want string) string {
	var digests []string
	pr, err := t.docker(ctx, composeReadTO, 1<<16, bin, "image", "inspect", "--format", "{{json .RepoDigests}}", "--", image)
	if err != nil || pr.ExitCode() != 0 || json.Unmarshal(bytes.TrimSpace(pr.Stdout), &digests) != nil {
		return ""
	}
	digests = slices.DeleteFunc(digests, func(d string) bool { return digestOf(d) == "" })
	if i := slices.IndexFunc(digests, func(d string) bool { return imageRepo(d) == imageRepo(want) }); i >= 0 {
		return digests[i]
	} else if len(digests) > 0 {
		return digests[0]
	}
	return ""
}

// resolveDigest pins image to repo@sha256. A reference with a digest is
// kept; otherwise the registry is asked, read-only, with `docker buildx
// imagetools inspect`, falling back to the local RepoDigests on hosts
// without buildx or registry access. up runs exactly this reference, so what
// the card shows is what compose pulls and starts.
func (t *composeManageTool) resolveDigest(ctx context.Context, bin, image string) (string, error) {
	if digestOf(image) != "" {
		return image, nil
	}
	pr, err := t.docker(ctx, composeReadTO, 4096, bin, "buildx", "imagetools", "inspect", "--format", "{{json .Manifest.Digest}}", "--", image)
	if d := strings.Trim(strings.TrimSpace(string(pr.Stdout)), `"`); err == nil && pr.ExitCode() == 0 && composeDigest.MatchString(d) {
		return imageRepo(image) + "@" + d, nil
	}
	if ref := t.repoDigest(ctx, bin, image, image); ref != "" {
		return ref, nil
	}
	return "", fmt.Errorf("compose_manage: cannot resolve a sha256 digest for image %s (registry unreachable and no local copy); pin it as image@sha256:... in the compose file", image)
}

func digestOf(ref string) string {
	if _, d, ok := strings.Cut(ref, "@"); ok && composeDigest.MatchString(d) {
		return d
	}
	return ""
}

// imageRepo strips the tag and digest from an image reference.
func imageRepo(ref string) string {
	ref, _, _ = strings.Cut(ref, "@")
	if i := strings.LastIndexByte(ref, ':'); i > strings.LastIndexByte(ref, '/') {
		ref = ref[:i]
	}
	return ref
}

func (t *composeManageTool) Precheck(raw json.RawMessage) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*composeReadTO)
	defer cancel()
	_, err := t.load(ctx, raw)
	return err
}

// Review builds the Effect Card and binds the plan digest to the hash of the
// exact argument bytes for Run.
func (t *composeManageTool) Review(ctx context.Context, raw json.RawMessage) (approval.EffectCard, error) {
	p, err := t.plan(ctx, raw)
	if err != nil {
		return approval.EffectCard{}, err
	}
	a := p.a
	var changes []approval.Change
	var names, notes, unchanged []string
	for _, s := range p.services {
		if s.Action == "unchanged" {
			unchanged = append(unchanged, s.Name)
			continue
		}
		names = append(names, s.Name)
		before, after := cmp.Or(s.State, "unknown state")+" on "+cmp.Or(s.Prior, "unknown image digest"), "running on "+s.Target
		switch {
		case s.Action == "create":
			before = "not created"
		case a.Action == "stop":
			after = "stopped on " + cmp.Or(s.Prior, "unknown image digest")
		case a.Action == "restart":
			after = "restarted on " + cmp.Or(s.Prior, "unknown image digest")
		}
		changes = append(changes, approval.Change{Kind: approval.ChangeContainer, Subject: p.project + "/" + s.Name, Action: s.Action,
			Before: before, After: after, Stateful: s.Stateful && a.Action == "up"})
		if s.Stateful {
			notes = append(notes, fmt.Sprintf("%s has writable data volume %s; %s", s.Name, strings.Join(s.Writable, ", "),
				map[bool]string{false: "a failed upgrade will NOT be rolled back automatically",
					true: "rollback_stateful: a failed upgrade rolls the image back, but data the new version wrote stays"}[a.RollbackStateful]))
		}
	}
	verb := map[string]string{"plan": "Plan: update", "up": "Update", "restart": "Restart", "stop": "Stop"}[a.Action]
	summary := fmt.Sprintf("%s %d service%s in project %s", verb, len(names), map[bool]string{true: "", false: "s"}[len(names) == 1], p.project)
	if len(unchanged) > 0 {
		summary += "; image unchanged: " + strings.Join(unchanged, ", ")
	}
	rev := approval.Reversible
	undo := ""
	switch {
	case a.Action == "plan":
		notes = append(notes, "Preview only; nothing is changed")
	case len(notes) > 0 && a.RollbackStateful:
		rev = approval.Recoverable
		undo = "Restore the prior images using the rollback journal. Restore written volume data from a separate backup."
	case len(notes) > 0:
		rev = approval.Irreversible
		undo = "On failure use the reported rollback command to restore prior images. Restore volume data separately from backup."
	case a.Action == "up":
		rev = approval.Recoverable
		undo = "Restore prior images using the rollback journal. Remove newly created containers or stop newly started ones to restore prior state."
		for _, s := range p.affected() {
			if s.Changing && s.Prior == "" {
				rev = approval.ReversibilityUnknown
				undo = "A prior registry digest is missing. Restore it from a trusted backup before attempting rollback."
				break
			}
		}
	case a.Action == "stop":
		undo = "Start the listed containers in this Compose project."
	case a.Action == "restart":
		undo = "Start or stop each container to restore its prior running state."
	}
	if len(notes) > 0 {
		summary += ". " + strings.Join(notes, ". ")
	}
	if a.Action != "plan" {
		summary += ". The reviewed Compose config is passed on standard input."
	}
	card := approval.EffectCard{Action: composeManageName, Summary: summary, Command: shellJoin(t.mutationArgv(p)),
		Target: approval.Target{Host: t.host}, Changes: changes, Reversibility: rev, Undo: undo,
		Effects: composeEffects(a.Action, p.project, names)}
	card.SalientTarget = approval.SalientTarget(card)
	card.Tier = approval.EffectiveTier(card)
	if a.Action != "plan" {
		card.PlanDigest = hex.EncodeToString(p.digest[:])
		t.recordReview(raw, p.digest, time.Now().Add(composeReviewTTL))
	}
	return card, nil
}

// mutationArgv is the exact command Run executes for p (for plan, the read
// that resolves it). up and named services act on the affected services only.
func (t *composeManageTool) mutationArgv(p *composePlan) []string {
	var svcs []string
	if p.a.Action != "stop" || len(p.a.Services) > 0 {
		svcs = []string{"--"}
		for _, s := range p.affected() {
			svcs = append(svcs, s.Name)
		}
	}
	switch p.a.Action {
	case "up":
		return p.resolvedCompose(t.journalPath(p, "pin"), append([]string{"up", "-d", "--wait", "--wait-timeout", t.waitSecs(), "--no-deps"}, svcs...)...)
	case "restart", "stop":
		return p.resolvedCompose("", append([]string{p.a.Action}, svcs...)...)
	}
	return p.compose("", "config", "--format", "json")
}

func (t *composeManageTool) waitSecs() string { return strconv.Itoa(int(t.wait.Seconds())) }

func (t *composeManageTool) journalPath(p *composePlan, kind string) string {
	return filepath.Join(t.journalDir, fmt.Sprintf("%s-%s.%s.json", p.project, hex.EncodeToString(p.digest[:6]), kind))
}

// Run takes the single-use review for these exact argument bytes, re-resolves
// the plan and refuses when it differs; then it applies and verifies it.
func (t *composeManageTool) Run(ctx context.Context, raw json.RawMessage) (Result, error) {
	if t == nil {
		return Result{}, errNotConstructed
	}
	return t.seal(t.run(ctx, raw))
}

func (t *composeManageTool) run(ctx context.Context, raw json.RawMessage) (Result, error) {
	a, err := t.parse(raw)
	if err != nil {
		return Result{}, err
	}
	var review planReview
	if a.Action != "plan" {
		var ok bool
		if review, ok = t.takeReview(ctx, raw); !ok {
			return Result{}, errors.New("compose_manage: no current review matches these exact arguments; it must be reviewed and approved again")
		}
		select {
		case t.apply <- struct{}{}:
			defer func() { <-t.apply }()
		case <-ctx.Done():
			return Result{}, context.Cause(ctx)
		}
	}
	if err := t.pruneComposeJournal(); err != nil {
		return Result{}, err
	}
	p, err := t.plan(ctx, raw)
	if err != nil {
		return Result{}, err
	}
	header := planText(p)
	switch {
	case a.Action == "plan":
		return t.result(p, header, "", ""), nil
	case p.digest != review.digest || !time.Now().Before(review.expires):
		return Result{}, errors.New("compose_manage: the compose plan changed since it was reviewed; review it again")
	case len(p.affected()) == 0:
		return t.result(p, header+"nothing to do", "", ""), nil
	case a.Action == "up":
		return t.up(ctx, p, header)
	}
	out, failure := t.exec(ctx, p, t.mutationArgv(p), p.affected())
	if failure != "" {
		return t.result(p, header+"FAILED: "+failure, out, failure), nil
	}
	return t.result(p, header+"verified", out, ""), nil
}

// exec runs one mutating compose command, then checks svcs with compose ps
// (stopped; or running, and healthy where a health check exists). It returns
// the command output and "" or why it failed.
func (t *composeManageTool) exec(ctx context.Context, p *composePlan, argv []string, svcs []composeServicePlan) (string, string) {
	pr, err := t.dockerInput(ctx, t.wait+3*time.Minute, t.outputBytes+maskSlack, p.config, argv...)
	if err != nil {
		return "", err.Error()
	}
	out := strings.TrimSpace(string(pr.Stdout) + "\n" + string(pr.Stderr))
	if pr.ExitCode() != 0 {
		return out, fmt.Sprintf("docker compose %s exited with status %d", p.a.Action, pr.ExitCode())
	}
	states, err := t.states(ctx, p)
	if err != nil {
		return out, "verification failed: " + err.Error()
	}
	var bad []string
	for _, s := range svcs {
		switch c := states[s.Name]; {
		case s.Action == "stop":
			if c.State == "running" || c.State == "restarting" {
				bad = append(bad, s.Name+" is still "+c.State)
			}
		case c.State != "running":
			bad = append(bad, s.Name+" is "+cmp.Or(c.State, "missing")+", not running")
		case (s.health || c.Health != "") && c.Health != "healthy":
			bad = append(bad, s.Name+" health is "+cmp.Or(c.Health, "unknown")+", not healthy")
		}
	}
	if len(bad) > 0 {
		return out, "verification failed: " + strings.Join(bad, "; ")
	}
	return out, ""
}

// up journals the prior digests, runs compose with the digest-pinned
// override and verifies. On failure it rolls stateless (and opted-in
// stateful) services back to the journaled digests and halts stateful ones,
// reporting the exact manual rollback command.
func (t *composeManageTool) up(ctx context.Context, p *composePlan, header string) (Result, error) {
	prior, target := map[string]any{}, map[string]any{}
	for _, s := range p.services {
		target[s.Name] = map[string]string{"image": s.Target}
		if s.Prior != "" {
			prior[s.Name] = map[string]string{"image": s.Prior}
		}
	}
	journal, pin := t.journalPath(p, "rollback"), t.journalPath(p, "pin")
	meta := map[string]any{"project": p.project, "project_dir": p.dir, "file": p.file, "time": time.Now().UTC()}
	if err := t.writePrivate(journal, map[string]any{"x-cvkeharness-journal": meta, "services": prior}); err != nil {
		return Result{}, fmt.Errorf("compose_manage: write the prior-digest journal: %w", err)
	}
	if err := t.writePrivate(pin, map[string]any{"services": target}); err != nil {
		return Result{}, fmt.Errorf("compose_manage: write the pinned override: %w", err)
	}
	defer os.Remove(pin)
	header += "journal: " + journal + "\n"
	out, failure := t.exec(ctx, p, t.mutationArgv(p), p.affected())
	if failure == "" {
		return t.result(p, header+"verified running and healthy", out, ""), nil
	}
	header += "FAILED: " + failure + "\n"
	var back []composeServicePlan
	var halted []string
	rollback := []string{"up", "-d", "--wait", "--wait-timeout", t.waitSecs(), "--no-deps", "--"}
	for _, s := range p.affected() {
		switch {
		case !s.Changing:
		case s.Prior == "":
			header += s.Name + ": no automatic rollback possible: its prior image has no registry digest\n"
		case s.Stateful && !p.a.RollbackStateful:
			halted = append(halted, s.Name)
			header += fmt.Sprintf("HALTED, not rolled back: %s has writable volume %s and is left as it is now, on %s.\n  prior digest: %s\n  manual rollback: %s\n",
				s.Name, strings.Join(s.Writable, ", "), s.Target, s.Prior, shellJoin(p.compose(journal, append(slices.Clone(rollback), s.Name)...)))
		default:
			back, rollback = append(back, s), append(rollback, s.Name)
		}
	}
	if len(back) > 0 {
		rbArgs := p.resolvedCompose(journal, rollback...)
		rbOut, rbFail := t.exec(ctx, p, rbArgs, back)
		out += "\n[rollback]\n" + rbOut
		header += "rollback: " + shellJoin(rbArgs) + "\n"
		if rbFail == "" {
			header, failure = header+"rolled back automatically to the journaled prior digest and verified healthy\n", failure+"; rolled back and verified"
		} else {
			header, failure = header+"rollback FAILED: "+rbFail+"\n", failure+"; rollback failed: "+rbFail
		}
	}
	if len(halted) > 0 {
		failure += "; halted without rollback: " + strings.Join(halted, ", ")
	}
	return t.result(p, header, out, failure), nil
}

var composeJournalName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*-[0-9a-f]{12}\.(rollback|pin)\.json$`)

func (t *composeManageTool) pruneComposeJournal() error {
	info, err := os.Lstat(t.journalDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("journal directory %s must be a private (0700) directory", t.journalDir)
	}
	root, err := os.OpenRoot(t.journalDir)
	if err != nil {
		return err
	}
	defer root.Close()
	entries, err := os.ReadDir(t.journalDir)
	if err != nil {
		return err
	}
	cutoff := time.Now().Add(-30 * 24 * time.Hour)
	for _, entry := range entries {
		if !composeJournalName.MatchString(entry.Name()) {
			continue
		}
		info, err := root.Lstat(entry.Name())
		if err == nil && info.Mode().IsRegular() && info.ModTime().Before(cutoff) {
			err = root.Remove(entry.Name())
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// writePrivate atomically writes v as JSON, mode 0600, in the private
// (0700) journal directory.
func (t *composeManageTool) writePrivate(path string, v any) error {
	if err := os.MkdirAll(t.journalDir, 0o700); err != nil {
		return err
	}
	if info, err := os.Lstat(t.journalDir); err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("journal directory %s must be a private (0700) directory", t.journalDir)
	}
	data, _ := json.MarshalIndent(v, "", "  ")
	f, err := os.CreateTemp(t.journalDir, ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(append(data, '\n')); err == nil {
		err = f.Close()
	} else {
		f.Close()
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func planText(p *composePlan) string {
	var b strings.Builder
	fmt.Fprintf(&b, "project: %s (%s)\naction: %s\n", p.project, p.file, p.a.Action)
	for _, s := range p.services {
		fmt.Fprintf(&b, "- %s: %s", s.Name, s.Action)
		if s.Target != "" {
			fmt.Fprintf(&b, " %s -> %s", cmp.Or(s.Prior, "none"), s.Target)
		} else if s.Prior != "" {
			fmt.Fprintf(&b, " (%s)", s.Prior)
		}
		if s.Stateful {
			fmt.Fprintf(&b, " [stateful: writable %s; halt-and-notify on failure unless rollback_stateful]", strings.Join(s.Writable, ", "))
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// result masks and caps the output. Container output is third-party text,
// so every result is tainted; a non-empty failure marks it Failed.
func (t *composeManageTool) result(p *composePlan, header, body, failure string) Result {
	if body = strings.TrimSpace(body); body != "" {
		body = untrustedHeader("docker compose") + body + untrustedFooter + "\n"
	}
	res := finish(strings.TrimSuffix(header, "\n")+"\n", body, false, true, t.outputBytes)
	res.Taint, res.Failed, res.FailDetail = composeManageName+":"+p.project, failure != "", clipHead(secrets.Mask(failure), 512)
	return res
}

// docker runs one fixed argv (argv[0] is the resolved docker binary) under
// proc Tier B: sanitized environment plus the operator's passthrough, the
// trusted PATH, cwd /, no stdin, capped output, group kill on timeout. On
// error the returned result is an empty, failed one.
func (t *composeManageTool) docker(ctx context.Context, timeout time.Duration, capBytes int, argv ...string) (*proc.Result, error) {
	return t.dockerInput(ctx, timeout, capBytes, nil, argv...)
}

func (t *composeManageTool) dockerInput(ctx context.Context, timeout time.Duration, capBytes int, input []byte, argv ...string) (*proc.Result, error) {
	failed := &proc.Result{Stages: []proc.Stage{{ExitCode: -1}}}
	env, err := proc.Env(proc.TierB, t.envOpts)
	if err != nil {
		return failed, fmt.Errorf("compose_manage: %w", err)
	}
	defer env.Cleanup()
	vars := setEnv(env.Vars, "PATH", strings.Join(t.trustedPath, string(os.PathListSeparator)))
	for _, kv := range diagEnvFixed {
		vars = setEnv(vars, kv[0], kv[1])
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env, cmd.Dir = vars, string(filepath.Separator)
	var stdin io.Reader
	if input != nil {
		stdin = bytes.NewReader(input)
	}
	pr, err := proc.Run(ctx, proc.Options{Tier: proc.TierB, Timeout: timeout, StdoutCap: capBytes, StderrCap: 64 << 10, Stdin: stdin}, cmd)
	switch {
	case err != nil:
		return failed, fmt.Errorf("compose_manage: run docker: %w", err)
	case pr.Canceled:
		return failed, context.Cause(ctx)
	case pr.TimedOut:
		return failed, fmt.Errorf("compose_manage: docker %s timed out after %s", strings.Join(argv[1:min(3, len(argv))], " "), timeout)
	case pr.Stages[0].Err != nil:
		return failed, fmt.Errorf("compose_manage: docker: %w", pr.Stages[0].Err)
	}
	return pr, nil
}

// shellJoin renders argv for display and copy-paste, single-quoting every
// argument that is not plainly safe.
func shellJoin(argv []string) string {
	out := slices.Clone(argv)
	for i, s := range out {
		if s == "" || strings.ContainsFunc(s, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("@%+=:,./_-", r))
		}) {
			out[i] = "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
		}
	}
	return strings.Join(out, " ")
}
