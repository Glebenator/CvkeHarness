package tools

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/glebenator/cvkeharness/internal/safefs"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/shell"
)

// The compose safety gate has two halves. The local half (composeSource)
// runs in Precheck and Effects, before any policy decision, and never starts
// a process: it opens the project through safefs, reads the compose file
// (whose bytes compose is later handed on standard input), the project .env
// and every file those bytes make compose read while resolving (include,
// extends, env_file, label_file), and refuses anything outside the project,
// behind a symlink, protected or credential-named (an environment file may
// carry a .env-style name; see compose_env.go). The resolved half (gate) runs on
// `docker compose config --format json` in Review and Run: every service
// field is either known safe, checked, or refused.

const (
	composeMaxRefs  = 32
	composeMaxDepth = 4
)

var (
	// A bind source at, beneath or above a system tree exposes the host; one
	// at or above a home root (so also "/") exposes every user's home.
	composeTrees = []string{"/etc", "/proc", "/sys", "/dev", "/root", "/boot", "/run", "/var", "/usr", "/bin", "/sbin",
		"/lib", "/lib32", "/lib64", "/libx32", "/opt", "/System", "/Library", "/Applications", "/private/etc", "/private/var"}
	composeRoots   = []string{"/home", "/Users"}
	composeSockets = []string{"docker.sock", "podman.sock", "containerd.sock", "crio.sock", "cri-dockerd.sock"}
	// composeSafeCaps are the capabilities cap_add may name without an
	// allowlist entry: exactly the intersection of the engines' default
	// sets. Docker (moby oci/caps/defaults.go) grants CHOWN, DAC_OVERRIDE,
	// FSETID, FOWNER, MKNOD, NET_RAW, SETGID, SETUID, SETFCAP, SETPCAP,
	// NET_BIND_SERVICE, SYS_CHROOT, KILL and AUDIT_WRITE; Podman
	// (containers.conf default_capabilities) grants the same set without
	// MKNOD, NET_RAW and AUDIT_WRITE. A container already holds every one of
	// these unless the compose file drops it, so re-adding one (the usual
	// pattern after cap_drop: ALL) can never give a service more than a
	// default container of either engine has: it is a narrowing, not an
	// escalation, and needs no review. The three Docker-only defaults are
	// left out on purpose: under Podman they would be a real grant (raw
	// sockets, device nodes, audit writes), so they need a
	// compose.allow_cap_add entry like every other capability.
	composeSafeCaps = []string{"CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "NET_BIND_SERVICE", "SETFCAP",
		"SETGID", "SETPCAP", "SETUID", "SYS_CHROOT"}
	// composeNamespaceModes are the namespace settings that keep a service
	// in its own namespaces. host, container:<id> and service:<name> share
	// another's and need a compose.allow_host_namespaces entry.
	composeNamespaceModes = map[string][]string{
		"pid": {""}, "uts": {""}, "userns_mode": {""}, "cgroup": {"", "private"},
		"ipc": {"", "private", "shareable", "none"}, "network_mode": {"", "bridge", "none", "default"},
	}
	// composeSafeFields are resolved service fields that cannot reach the
	// host. Every other field is checked by gate or refused, so a Compose
	// release that adds a field fails closed.
	composeSafeFields = []string{"annotations", "attach", "blkio_config", "cap_drop", "command", "configs", "container_name",
		"cpu_count", "cpu_percent", "cpu_period", "cpu_quota", "cpu_rt_period", "cpu_rt_runtime", "cpu_shares", "cpus",
		"cpuset", "depends_on", "develop", "dns", "dns_opt", "dns_search", "domainname", "entrypoint", "environment",
		"expose", "external_links", "extra_hosts", "group_add", "healthcheck", "hostname", "image", "init", "labels",
		"links", "logging", "mac_address", "mem_limit", "mem_reservation", "mem_swappiness", "memswap_limit", "networks",
		"oom_kill_disable", "oom_score_adj", "pids_limit", "platform", "ports", "profiles", "pull_policy", "read_only",
		"restart", "scale", "secrets", "shm_size", "stdin_open", "stop_grace_period", "stop_signal", "storage_opt",
		"tmpfs", "tty", "ulimits", "user", "working_dir"}
	composeCheckedFields = []string{"build", "cap_add", "cgroup", "cgroup_parent", "credential_spec", "deploy",
		"device_cgroup_rules", "devices", "gpus", "ipc", "isolation", "network_mode", "pid", "post_start", "pre_stop",
		"privileged", "provider", "runtime", "security_opt", "sysctls", "use_api_socket", "userns_mode", "uts",
		"volumes", "volumes_from"}
	composeTopFields = []string{"name", "services", "networks", "volumes", "secrets", "configs"}
)

// composeSource is the project as read locally, before any process runs.
type composeSource struct {
	dir, file string // real paths of the project directory and compose file
	raw       []byte // the compose file bytes compose resolves (on stdin)
	project   string // the project name the effects and confirmation use
	envFile   string // real path of the project .env compose resolves with, "" for none
	envs      []composeEnvFile
	refs      []composeRef
}

// composeRef is one file the compose bytes make compose read: its path
// inside the project and the digest of what was read (zero and missing for
// an optional env_file that does not exist).
type composeRef struct {
	rel     string
	sum     [sha256.Size]byte
	data    []byte // the verified bytes, copied into the resolve snapshot
	missing bool
	env     bool // an environment file (read with readComposeEnvFile)
}

// How read treats a referenced file.
type composeRefKind int

const (
	refPlain         composeRefKind = iota // compose file or label_file
	refContainerEnv                        // a service env_file: values for the container
	refInterpolation                       // the project .env or an include env_file: interpolation values
)

// source performs the local half of the gate. It starts no process.
func (t *composeManageTool) source(a composeManageArgs) (*composeSource, error) {
	if t.goos != "linux" && t.goos != "darwin" {
		return nil, composeRefusal(a.ProjectDir, "compose_manage supports Linux and macOS hosts only, not "+t.goos, errors.ErrUnsupported)
	}
	if reason, denied := t.set.Denied(a.ProjectDir); denied {
		return nil, composeRefusal(a.ProjectDir, "project_dir is a "+reason, safefs.ErrProtected)
	}
	dir, err := t.fs.OpenDir(a.ProjectDir)
	if err != nil {
		return nil, composeOpenErr(a.ProjectDir, err)
	}
	defer dir.Close()
	src := &composeSource{dir: dir.RealPath()}
	if src.dir == "/" || pathWithin(src.dir, t.stateDir) {
		return nil, composeRefusal(src.dir, "project_dir is the root or inside the harness state directory", errComposeRefused)
	}
	names := composeFiles
	if a.File != "" {
		names = []string{a.File}
	}
	for _, name := range names {
		data, real, err := readProjectFile(dir, name)
		if err == nil {
			src.file, src.raw = real, data
			break
		}
		if a.File != "" || !errors.Is(err, os.ErrNotExist) {
			return nil, composeOpenErr(name, err)
		}
	}
	if src.file == "" {
		return nil, fmt.Errorf("compose_manage: no %s in %s", strings.Join(names, ", "), src.dir)
	}
	// The project is named after its directory, as the effects and the
	// operator's confirmation name it before anything runs; a compose file
	// may repeat that name but not choose another (M2), nor may .env.
	src.project = composeDirProject(a.ProjectDir)
	in := &composeInspect{t: t, dir: dir, src: src, seen: map[string]bool{}}
	// A project .env is what Compose interpolates the compose file with. It
	// is read and digested here like every other reference, and compose
	// resolves with exactly this file (--env-file); later commands get the
	// resolved spec and no env file. Lstat sees it (or a symlink in its
	// place) without following; safefs reports the credential name as
	// protected, which is presence.
	if _, err := dir.Lstat(".env"); !errors.Is(err, os.ErrNotExist) {
		if _, _, ok := in.read("project_dir", "env file", ".", ".env", true, refInterpolation); ok {
			src.envFile = filepath.Join(src.dir, ".env")
		}
	}
	doc := in.file(".", src.raw, 0)
	if len(in.bad) > 0 {
		slices.Sort(in.bad)
		return nil, composeRefusal(src.dir, "the compose project cannot be resolved safely: "+strings.Join(slices.Compact(in.bad), "; "), errComposeRefused)
	}
	if !composeProject.MatchString(src.project) {
		return nil, composeRefusal(src.dir, "the project directory name gives no valid Compose project name", errComposeRefused)
	}
	if name, ok := doc["name"]; ok && name != src.project {
		return nil, composeRefusal(src.file, fmt.Sprintf("the compose file sets name: %q, but compose_manage names the project after its directory (%q); "+
			"remove name: or rename the directory", fmt.Sprint(name), src.project), errComposeRefused)
	}
	return src, nil
}

// composeDirProject is the project name Compose derives from a directory
// (as given, not resolved):
// its base name, lowercased, keeping [a-z0-9_-] and dropping a leading
// separator.
func composeDirProject(dir string) string {
	name := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
			return r
		}
		return -1
	}, strings.ToLower(filepath.Base(dir)))
	return strings.TrimLeft(name, "_-")
}

func composeOpenErr(target string, err error) error {
	switch {
	case errors.Is(err, safefs.ErrProtected):
		return composeRefusal(target, "it is a protected or credential path", err)
	case errors.Is(err, safefs.ErrSymlink), errors.Is(err, safefs.ErrHardLink), errors.Is(err, safefs.ErrNotRegular):
		return composeRefusal(target, err.Error(), err)
	}
	return fmt.Errorf("compose_manage: %s: %w", target, err)
}

// readProjectFile reads rel (slash separated, inside dir) through safefs:
// no component may be a symlink, and the file must be a regular,
// single-link, unprotected file of at most composeSpecCap bytes.
func readProjectFile(dir *safefs.Dir, rel string) ([]byte, string, error) {
	parts := strings.Split(filepath.ToSlash(rel), "/")
	cur := dir
	for _, part := range parts[:len(parts)-1] {
		next, err := cur.OpenDir(part)
		if err != nil {
			return nil, "", err
		}
		defer next.Close()
		cur = next
	}
	f, err := cur.OpenFile(parts[len(parts)-1])
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, composeSpecCap+1))
	if err == nil && len(data) > composeSpecCap {
		err = fmt.Errorf("%s is larger than 512 KB", rel)
	}
	return data, f.RealPath(), err
}

type composeInspect struct {
	t    *composeManageTool
	dir  *safefs.Dir
	src  *composeSource
	seen map[string]bool
	bad  []string
}

func (in *composeInspect) refuse(format string, args ...any) {
	in.bad = append(in.bad, fmt.Sprintf(format, args...))
}

// file inspects one compose file (rel directory base, for relative paths)
// and returns its top-level mapping.
func (in *composeInspect) file(base string, data []byte, depth int) map[string]any {
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		in.refuse("compose file %s is not valid YAML", base)
		return nil
	}
	for _, item := range composeList(doc["include"]) {
		paths, envs := item, any(nil)
		if m, ok := item.(map[string]any); ok {
			paths, envs = m["path"], m["env_file"]
			if pd, set := m["project_directory"]; set && pd != nil {
				in.refuse("include: project_directory is not supported")
			}
		}
		for _, p := range composeList(paths) {
			in.compose("include", base, p, depth)
		}
		for _, p := range composeList(envs) {
			in.read("include", "env_file", base, p, true, refInterpolation)
		}
	}
	services, _ := doc["services"].(map[string]any)
	for _, name := range slices.Sorted(maps.Keys(services)) {
		svc, _ := services[name].(map[string]any)
		owner := "service " + name
		for _, e := range composeList(svc["env_file"]) {
			p, required := e, true
			if m, ok := e.(map[string]any); ok {
				p = m["path"]
				if r, ok := m["required"].(bool); ok {
					required = r
				}
			}
			in.read(owner, "env_file", base, p, required, refContainerEnv)
		}
		for _, p := range composeList(svc["label_file"]) {
			in.read(owner, "label_file", base, p, true, refPlain)
		}
		if ext, ok := svc["extends"].(map[string]any); ok && ext["file"] != nil {
			in.compose(owner+": extends", base, ext["file"], depth)
		}
	}
	return doc
}

// compose reads and inspects a referenced compose file (include, extends).
func (in *composeInspect) compose(owner, base string, p any, depth int) {
	rel, data, ok := in.read(owner, "file", base, p, true, refPlain)
	if !ok || data == nil {
		return
	}
	if depth+1 > composeMaxDepth {
		in.refuse("%s: %s nests compose files more than %d deep", owner, rel, composeMaxDepth)
		return
	}
	in.file(filepath.Dir(rel), data, depth+1)
}

// read resolves p against base inside the project, reads it through safefs
// and records its digest. It returns the project-relative path and data.
// An environment file is also parsed: its names are kept for the card, its
// values only to mask them, and an interpolation file may not configure
// Compose or the engine.
func (in *composeInspect) read(owner, field, base string, p any, required bool, kind composeRefKind) (string, []byte, bool) {
	s, ok := p.(string)
	switch {
	case !ok || s == "":
		in.refuse("%s: %s must be a file path", owner, field)
		return "", nil, false
	case strings.ContainsAny(s, "$") || strings.HasPrefix(s, "~"):
		in.refuse("%s: %s %s uses a variable or ~; spell the path literally", owner, field, s)
		return "", nil, false
	case filepath.IsAbs(s) && !pathWithin(filepath.Clean(s), in.src.dir):
		in.refuse("%s: %s %s is outside the project directory", owner, field, s)
		return "", nil, false
	case filepath.IsAbs(s):
		// Compose resolves the project from a private snapshot of the
		// verified bytes; an absolute path would make it read the live
		// file again (see composeSnapshot).
		in.refuse("%s: %s %s is an absolute path; spell it relative to the project directory", owner, field, s)
		return "", nil, false
	}
	rel := filepath.Clean(filepath.Join(base, s))
	if rel == "" || rel == "." || !pathWithin(filepath.Join(in.src.dir, rel), in.src.dir) {
		in.refuse("%s: %s %s is outside the project directory", owner, field, s)
		return "", nil, false
	}
	if in.seen[rel] {
		return rel, nil, true
	}
	in.seen[rel] = true
	if len(in.src.refs) >= composeMaxRefs {
		in.refuse("%s: more than %d referenced files", owner, composeMaxRefs)
		return "", nil, false
	}
	env := kind != refPlain
	data, _, err := readProjectFile(in.dir, rel)
	if env {
		data, _, err = readComposeEnvFile(in.dir, rel, in.t.set)
	}
	switch {
	case err == nil && env:
		parsed, perr := parseComposeEnv(filepath.ToSlash(rel), data)
		if perr != nil {
			in.refuse("%s: %s: %v", owner, field, perr)
			return "", nil, false
		}
		if kind == refInterpolation {
			for _, name := range parsed.names {
				if composeEnvRefusal(name, parsed.settings[strings.ToUpper(name)], in.src.project) {
					if strings.EqualFold(name, "COMPOSE_PROJECT_NAME") {
						in.refuse("%s: %s %s sets COMPOSE_PROJECT_NAME to another project than the reviewed %q; "+
							"compose_manage names the project after its directory", owner, field, s, in.src.project)
						return "", nil, false
					}
					in.refuse("%s: %s %s sets %s, which configures Compose or the container engine rather than the containers; "+
						"the project, files, profiles and engine come from the tool arguments and the operator's environment", owner, field, s, name)
					return "", nil, false
				}
			}
		}
		in.src.envs = append(in.src.envs, parsed)
		in.src.refs = append(in.src.refs, composeRef{rel: rel, sum: sha256.Sum256(data), data: data, env: true})
		return rel, data, true
	case err == nil:
		in.src.refs = append(in.src.refs, composeRef{rel: rel, sum: sha256.Sum256(data), data: data})
		return rel, data, true
	case errors.Is(err, fs.ErrNotExist) && !required:
		in.src.refs = append(in.src.refs, composeRef{rel: rel, missing: true, env: env})
		return rel, nil, true
	case errors.Is(err, safefs.ErrProtected):
		in.refuse("%s: %s %s is a protected or credential file", owner, field, s)
	case errors.Is(err, safefs.ErrSymlink):
		in.refuse("%s: %s %s is reached through a symlink", owner, field, s)
	case errors.Is(err, safefs.ErrHardLink):
		in.refuse("%s: %s %s has more than one hard link", owner, field, s)
	case errors.Is(err, safefs.ErrNotRegular):
		in.refuse("%s: %s %s is not a regular file", owner, field, s)
	case errors.Is(err, fs.ErrNotExist):
		in.refuse("%s: %s %s does not exist", owner, field, s)
	default:
		in.refuse("%s: %s %s cannot be read safely", owner, field, s)
	}
	return "", nil, false
}

// composeList treats a scalar as a one-item list.
func composeList(v any) []any {
	switch v := v.(type) {
	case nil:
		return nil
	case []any:
		return v
	}
	return []any{v}
}

// unchanged re-reads every referenced file after compose resolved the
// project: a file swapped while compose read it fails the run.
func (t *composeManageTool) unchanged(src *composeSource) error {
	dir, err := t.fs.OpenDir(src.dir)
	if err != nil {
		return composeOpenErr(src.dir, err)
	}
	defer dir.Close()
	for _, ref := range src.refs {
		data, _, err := readProjectFile(dir, ref.rel)
		if ref.env {
			data, _, err = readComposeEnvFile(dir, ref.rel, t.set)
		}
		if (ref.missing && !errors.Is(err, fs.ErrNotExist)) || (!ref.missing && (err != nil || sha256.Sum256(data) != ref.sum)) {
			return composeRefusal(ref.rel, "a file the compose project references changed while it was resolved; review again", errComposeRefused)
		}
	}
	return nil
}

// composeService is what the gate and the plan read of one resolved
// service; gate also checks the field names of the raw object.
type composeService struct {
	Image, PID, IPC, UTS, Cgroup, Runtime, Isolation string
	VolumesFrom                                      []string          `json:"volumes_from"`
	Sysctls                                          json.RawMessage   `json:"sysctls"`
	CgroupParent                                     string            `json:"cgroup_parent"`
	NetworkMode                                      string            `json:"network_mode"`
	UsernsMode                                       string            `json:"userns_mode"`
	Build                                            json.RawMessage   `json:"build"`
	Privileged                                       bool              `json:"privileged"`
	CapAdd                                           []string          `json:"cap_add"`
	Devices                                          []json.RawMessage `json:"devices"`
	DeviceCgroupRules                                []string          `json:"device_cgroup_rules"`
	Gpus                                             json.RawMessage   `json:"gpus"`
	UseAPISocket                                     bool              `json:"use_api_socket"`
	Provider                                         json.RawMessage   `json:"provider"`
	CredentialSpec                                   json.RawMessage   `json:"credential_spec"`
	PostStart                                        []struct {
		Privileged bool `json:"privileged"`
	} `json:"post_start"`
	PreStop []struct {
		Privileged bool `json:"privileged"`
	} `json:"pre_stop"`
	Deploy *struct {
		Resources struct {
			Reservations struct {
				Devices []json.RawMessage `json:"devices"`
			} `json:"reservations"`
		} `json:"resources"`
	} `json:"deploy"`
	SecurityOpt []string `json:"security_opt"`
	Volumes     []struct {
		Type, Source string
		ReadOnly     bool `json:"read_only"`
		Bind         *struct {
			Propagation string `json:"propagation"`
		} `json:"bind"`
	} `json:"volumes"`
	Healthcheck *struct {
		Test    []string `json:"test"`
		Disable bool     `json:"disable"`
	} `json:"healthcheck"`
}

func composeEmpty(raw json.RawMessage) bool {
	b := bytes.TrimSpace(raw)
	return len(b) == 0 || slices.Contains([]string{"null", "{}", "[]", `""`, "false", "0"}, string(b))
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
	root := t.projectRoot(p, allow.ProjectRoots)
	host := func(owner, field, src string) {
		flag(!t.hostCritical(src, root) || slices.Contains(allow.HostMounts, filepath.Clean(src)), "%s: %s mounts host path %s", owner, field, src)
	}
	var top map[string]json.RawMessage
	var raw struct {
		Services map[string]map[string]json.RawMessage `json:"services"`
	}
	if json.Unmarshal(p.config, &top) != nil || json.Unmarshal(p.config, &raw) != nil {
		return composeRefusal(p.project, "the resolved compose spec could not be decoded", errComposeRefused)
	}
	for k := range top {
		flag(slices.Contains(composeTopFields, k) || strings.HasPrefix(k, "x-"), "top-level %s is not supported by compose_manage", k)
	}
	for _, name := range slices.Sorted(maps.Keys(p.spec.Services)) {
		s, owner := p.spec.Services[name], "service "+name
		if !composeName.MatchString(name) {
			bad = append(bad, fmt.Sprintf("service %q: invalid service name", name))
			continue
		}
		for field := range raw.Services[name] {
			flag(slices.Contains(composeSafeFields, field) || slices.Contains(composeCheckedFields, field) || strings.HasPrefix(field, "x-"),
				"%s: field %s is not supported by compose_manage's safety gate", owner, field)
		}
		privileged := slices.Contains(allow.Privileged, name)
		namespaces := slices.Contains(allow.HostNamespaces, name)
		flag(len(s.VolumesFrom) == 0, "%s: volumes_from is unsupported because inherited mounts cannot be reviewed", owner)
		flag(composeEmpty(s.Sysctls) || namespaces, "%s: sysctls require a host namespace allowlist entry", owner)
		flag(s.CgroupParent == "" || namespaces, "%s: cgroup_parent requires a host namespace allowlist entry", owner)
		flag(!s.Privileged || privileged, "%s: privileged: true", owner)
		for _, ns := range [][2]string{{"pid", s.PID}, {"network_mode", s.NetworkMode}, {"ipc", s.IPC}, {"userns_mode", s.UsernsMode}, {"uts", s.UTS}, {"cgroup", s.Cgroup}} {
			mode := strings.ToLower(strings.TrimSpace(ns[1]))
			switch kind, _, _ := strings.Cut(mode, ":"); {
			case slices.Contains(composeNamespaceModes[ns[0]], mode) || namespaces:
			case mode == "host":
				bad = append(bad, fmt.Sprintf("%s: %s: host", owner, ns[0]))
			case kind == "container" || kind == "service":
				bad = append(bad, fmt.Sprintf("%s: %s %s shares another container's namespace", owner, ns[0], ns[1]))
			default:
				bad = append(bad, fmt.Sprintf("%s: %s %q is not supported", owner, ns[0], ns[1]))
			}
		}
		for _, c := range s.CapAdd {
			c = strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(c)), "CAP_")
			flag(slices.Contains(composeSafeCaps, c) || slices.Contains(allow.CapAdd, c), "%s: cap_add %s is not in the allowed capability set", owner, c)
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
		flag(len(s.DeviceCgroupRules) == 0 || privileged, "%s: device_cgroup_rules grant raw host device access", owner)
		flag(composeEmpty(s.Gpus) || privileged, "%s: gpus grant host device access", owner)
		flag(s.Deploy == nil || len(s.Deploy.Resources.Reservations.Devices) == 0 || privileged, "%s: deploy.resources.reservations.devices grant host device access", owner)
		flag(s.Runtime == "" || privileged, "%s: runtime %s replaces the default container runtime", owner, s.Runtime)
		flag(!s.UseAPISocket || privileged, "%s: use_api_socket exposes the container engine", owner)
		flag(composeEmpty(s.Provider), "%s: provider runs a host plugin", owner)
		flag(s.Isolation == "" && composeEmpty(s.CredentialSpec), "%s: isolation and credential_spec are Windows-only and unsupported", owner)
		for _, hook := range append(slices.Clone(s.PostStart), s.PreStop...) {
			flag(!hook.Privileged || privileged, "%s: post_start/pre_stop hook runs privileged", owner)
		}
		for _, o := range s.SecurityOpt {
			opt := strings.ToLower(strings.TrimSpace(o))
			key, val := opt, ""
			if i := strings.IndexAny(opt, ":="); i >= 0 {
				key, val = strings.TrimSpace(opt[:i]), strings.TrimSpace(opt[i+1:])
			}
			flag((key == "no-new-privileges" && (val == "" || val == "true")) || privileged,
				"%s: security_opt %q is not allowed (only no-new-privileges:true)", owner, o)
		}
		for _, v := range s.Volumes {
			switch v.Type {
			case "bind":
				host(owner, "volumes", v.Source)
				if v.Bind != nil {
					prop := strings.ToLower(v.Bind.Propagation)
					flag(prop != "shared" && prop != "rshared" || privileged, "%s: volumes %s uses %s mount propagation", owner, v.Source, prop)
				}
			case "volume", "tmpfs", "image":
			default:
				bad = append(bad, fmt.Sprintf("%s: volumes type %q is not supported", owner, v.Type))
			}
		}
		if (p.a.Action == "up" || p.a.Action == "plan") && slices.Contains(p.targets, name) {
			b := bytes.TrimSpace(s.Build)
			flag(len(b) == 0 || string(b) == "null", "%s: build: local build contexts are not supported in v2.0; build and push the image, then reference it by tag or digest", owner)
			flag(len(b) > 0 || composeImage.MatchString(s.Image), "%s: image %q is missing or not a plain image reference", owner, s.Image)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(p.spec.Volumes)) {
		opts := p.spec.Volumes[name].DriverOpts
		d, owner := opts["device"], "volume "+name
		switch {
		case d != "" && !filepath.IsAbs(d):
			bad = append(bad, fmt.Sprintf("%s: driver_opts.device %s must be an absolute path", owner, d))
		case d != "":
			host(owner, "driver_opts.device", d)
		case strings.Contains(opts["o"], "bind"):
			bad = append(bad, fmt.Sprintf("%s: driver_opts.o bind without a device cannot be reviewed", owner))
		}
	}
	for kind, refs := range map[string]map[string]composeFileRef{"secret": p.spec.Secrets, "config": p.spec.Configs} {
		for name, v := range refs {
			if v.File == "" {
				continue
			}
			// A secret or config file is the project's own (it may well be a
			// key): it must stay inside the project, through any symlink.
			real, ok := resolveExisting(filepath.Clean(v.File))
			_, protectedPath := t.set.Contains(real)
			inside := filepath.IsAbs(v.File) && ok && pathWithin(v.File, p.dir) && pathWithin(real, p.dir) && !protectedPath
			flag(inside || slices.Contains(allow.HostMounts, filepath.Clean(v.File)), "%s %s: file %s is outside the project directory", kind, name, v.File)
		}
	}
	if len(bad) == 0 {
		return nil
	}
	slices.Sort(bad)
	return composeRefusal(p.project, p.mask.values("the resolved compose spec is unsafe: "+strings.Join(slices.Compact(bad), "; ")+
		" (an operator can allowlist exact items in the compose_manage configuration)"), errComposeRefused)
}

// composeSystemData are data trees inside the system trees that a listed
// project root may not be, nor contain: an engine's, the package
// manager's, logs, spools and runtime state.
var composeSystemData = []string{"/var/lib", "/var/run", "/var/log", "/var/cache", "/var/spool", "/var/db", "/var/mail",
	"/var/tmp", "/var/lib/docker", "/var/lib/containerd", "/var/lib/containers", "/usr/local", "/opt/homebrew", "/opt/local"}

// composeRootTrees are the system trees a listed project root may lie in:
// the application and service data roots.
var composeRootTrees = []string{"/opt", "/srv", "/var"}

// projectRoot returns the project's resolved directory when the operator
// listed it, as given or as resolved, in compose.allow_project_roots, and
// "" otherwise. A listed project may bind-mount its own subdirectories
// even when it lies in /opt, /srv or /var (/opt/app, /var/www/app):
// hostCritical waives only the system-tree rule for a source strictly
// inside it, so sockets, startup files, protected entries and the harness
// state stay refused there too. An entry is ignored when it is the root, a
// system tree, home root, home or the harness state, contains one or a
// system data tree (/var/lib, /var/log, /usr/local, ...), lies in one of
// those data trees or in a system tree other than /opt, /srv and /var, or
// overlaps the protected set.
func (t *composeManageTool) projectRoot(p *composePlan, roots []string) string {
	lexical := filepath.Clean(p.a.ProjectDir)
	listed := func(d string) bool {
		return slices.ContainsFunc(roots, func(r string) bool { return filepath.IsAbs(r) && filepath.Clean(r) == d })
	}
	if !listed(lexical) && !listed(p.dir) {
		return ""
	}
	for _, d := range []string{lexical, p.dir} {
		key := secrets.PathKey(filepath.ToSlash(d))
		above := func(c string) bool { return pathWithin(secrets.PathKey(filepath.ToSlash(c)), key) }
		inData := func(c string) bool { return pathWithin(key, secrets.PathKey(filepath.ToSlash(c))) }
		if !filepath.IsAbs(d) || d == "/" || t.set.Overlaps(d) || slices.ContainsFunc(composeSystemData, inData) ||
			slices.ContainsFunc(t.trees, inData) && !slices.ContainsFunc(t.rootTrees, inData) ||
			slices.ContainsFunc(append(append(append([]string{t.stateDir, t.home}, t.trees...), composeRoots...), composeSystemData...), above) {
			return ""
		}
		if _, denied := t.set.Denied(d); denied {
			return ""
		}
	}
	return p.dir
}

// hostCritical reports a host path whose mount would expose the host: the
// root, system trees, engine sockets, homes and their startup files, the
// harness state, or anything the protected set denies or contains. The path
// is checked as spelled and as resolved (a missing leaf through its deepest
// existing ancestor, since the engine creates it there); a path that cannot
// be resolved is critical. root, when set, is a listed project directory
// (projectRoot): a source strictly inside it, as spelled and as resolved,
// is exempt from the system-tree rule only.
func (t *composeManageTool) hostCritical(src, root string) bool {
	if !filepath.IsAbs(src) {
		return true
	}
	lexical := filepath.Clean(src)
	real, ok := resolveExisting(lexical)
	if !ok {
		return true
	}
	strictly := func(p string) bool { return root != "" && p != root && pathWithin(p, root) }
	own := strictly(lexical) && strictly(real)
	homes := []string{t.home}
	for _, p := range []string{lexical, real} {
		parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
		for _, root := range composeRoots {
			if len(parts) >= 2 && "/"+parts[0] == root {
				homes = append(homes, filepath.Join(root, parts[1]))
			}
		}
	}
	for _, p := range []string{lexical, real} {
		key := secrets.PathKey(filepath.ToSlash(p))
		within := func(base string) bool { return pathWithin(key, secrets.PathKey(filepath.ToSlash(base))) }
		above := func(base string) bool { return pathWithin(secrets.PathKey(filepath.ToSlash(base)), key) }
		trees := t.trees
		if own {
			trees = nil
		}
		if _, denied := t.set.Denied(p); denied || t.set.Overlaps(p) || shell.StartupPath(p) || slices.Contains(composeSockets, filepath.Base(p)) ||
			slices.ContainsFunc(append([]string{t.stateDir}, trees...), func(c string) bool { return within(c) || above(c) }) ||
			slices.ContainsFunc(composeRoots, above) {
			return true
		}
		for _, home := range homes {
			for _, entry := range shell.StartupEntries() {
				if c := filepath.Join(home, entry); within(c) || above(c) {
					return true
				}
			}
		}
	}
	return false
}

// resolveExisting resolves p's symlinks; for a missing leaf, through its
// deepest existing ancestor (where an engine would create it). It fails for
// a dangling symlink or an ancestor it cannot examine.
func resolveExisting(p string) (string, bool) {
	real, err := filepath.EvalSymlinks(p)
	switch {
	case err == nil:
		return real, true
	case !errors.Is(err, fs.ErrNotExist):
		return "", false
	}
	if _, err := os.Lstat(p); err == nil || !errors.Is(err, fs.ErrNotExist) {
		return "", false // present but unresolvable: a dangling symlink
	}
	parent := filepath.Dir(p)
	if parent == p {
		return "", false
	}
	base, ok := resolveExisting(parent)
	if !ok {
		return "", false
	}
	return filepath.Join(base, filepath.Base(p)), true
}

// pathWithin reports whether p is base or lies beneath it.
func pathWithin(p, base string) bool {
	rel, err := filepath.Rel(filepath.Clean(base), filepath.Clean(p))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
