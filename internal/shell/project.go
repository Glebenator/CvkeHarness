// Runs auto-profile commands in the execution mode of their route: project sandbox, project network or approved.

package shell

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"

	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

type Access string

const (
	AccessDefault Access = ""
	AccessNetwork Access = "network"
	AccessFull    Access = "full"
)

const (
	projectSandbox executionMode = "project sandbox"
	projectNetwork executionMode = "project network"
)

const (
	noProjectSandbox = "no project sandbox on this system"
	folderTooBroad   = "this folder is too broad for the project sandbox"
	sessionCache     = "session cache"
	uvSourceCaches   = 20
)

var projectSupported = sandbox.ProjectSupported

var packageStores = []string{"go/pkg", ".cargo/registry", ".cargo/git"}

func (x *Execution) auto() bool { return x.engine != nil && x.engine.Policy.AutoReview() }

func (x *Execution) Route() (Route, string) { return x.route, x.routeReason }

func (x *Execution) inProjectSandbox() bool {
	return x.mode == projectSandbox || x.mode == projectNetwork
}

func (x *Execution) sandboxed() bool { return x.Confined() || x.inProjectSandbox() }

func (x *Execution) SandboxName() string {
	switch x.mode {
	case projectSandbox:
		return "project sandbox"
	case projectNetwork:
		return "project sandbox with network"
	}
	return ""
}

func (x *Execution) SandboxNote() string {
	switch x.mode {
	case projectSandbox:
		return "in the project sandbox"
	case projectNetwork:
		return "in the project sandbox with network access"
	}
	return ""
}

func (x *Execution) checkAccess() error {
	switch {
	case x.access == AccessDefault:
		return nil
	case !x.auto():
		return errors.New("access is available only in auto mode")
	case x.access != AccessNetwork && x.access != AccessFull:
		return fmt.Errorf("access must be %q or %q", AccessNetwork, AccessFull)
	}
	return nil
}

func (x *Execution) findRoute() error {
	if !x.auto() {
		return nil
	}
	x.route, x.routeReason = x.assessment.Route(x.engine.Options.Home, x.engine.Options.Dir)
	if x.route == RouteBlocked {
		return fmt.Errorf("%w: always blocked in auto mode: %s", ErrDenied, x.routeReason)
	}
	return nil
}

func (x *Execution) markDenied(err error) {
	if x.auto() && errors.Is(err, ErrDenied) && x.route != RouteBlocked {
		x.route, x.routeReason = RouteBlocked, "the policy denies it"
	}
}

func (x *Execution) review(reason string) { x.route, x.routeReason = RouteReview, reason }

func (x *Execution) settle() error {
	if !x.auto() {
		return nil
	}
	if err := x.findRoute(); err != nil {
		return err
	}
	if x.route != RouteRead {
		x.loadScripts()
		x.loadPushes()
		if err := x.loadGitWork(); err != nil {
			return err
		}
	}
	if x.route != RouteSandbox && x.route != RouteReview {
		return nil
	}
	unsafe := x.checkDeletes()
	supported := x.engine.projectSandbox()
	allowed := x.projectRootAllowed(x.engine.Options.Dir)
	switch {
	case x.route == RouteReview:
		if x.mode == approvedShell && x.access != AccessFull && supported && allowed && x.assessment.NetworkConfinable() {
			x.mode = projectNetwork
		}
	case !supported:
		x.review(noProjectSandbox)
	case !allowed:
		x.review(folderTooBroad)
	case x.access == AccessFull:
		x.review("it asks to run outside the project sandbox")
	case x.access == AccessNetwork:
		x.mode = projectNetwork
		x.review("it asks for network access")
	default:
		x.mode = projectSandbox
		if unsafe != "" {
			x.review(unsafe)
		}
	}
	if x.inProjectSandbox() {
		x.writeRoots = x.projectWriteRoots()
	}
	return nil
}

func (x *Execution) projectRootAllowed(dir string) bool {
	if !ProjectRootAllowed(dir, x.engine.Options.Home) {
		return false
	}
	u, err := user.Current()
	return err != nil || !filepath.IsAbs(u.HomeDir) || ProjectRootAllowed(dir, u.HomeDir)
}

func (x *Execution) projectWriteRoots() []string {
	var roots []string
	add := func(dir string) {
		real, err := filepath.EvalSymlinks(dir)
		if err != nil || !x.projectRootAllowed(real) {
			return
		}
		if info, err := os.Lstat(real); err == nil && info.IsDir() {
			roots = append(roots, real)
		}
	}
	add(x.engine.Options.Dir)
	if x.engine.CacheDir != "" {
		add(x.engine.CacheDir)
	}
	if x.mode == projectNetwork {
		for _, store := range packageStores {
			add(filepath.Join(x.engine.Options.Home, filepath.FromSlash(store)))
		}
	}
	return roots
}

func (x *Execution) boundRoots() []string {
	roots := slices.Clone(x.writeRoots)
	cache, err := filepath.EvalSymlinks(x.engine.CacheDir)
	for i, root := range roots {
		if i > 0 && err == nil && root == cache {
			roots[i] = sessionCache
		}
	}
	return roots
}

func (x *Execution) runsSilently() bool {
	switch x.route {
	case RouteRead:
		read := []sp.Effect{{Setting: sp.SettingReadCommands}}
		return x.engine.Policy.Evaluate(read).Decision == sp.DecisionAllow
	case RouteSandbox:
		return x.mode == projectSandbox
	}
	return false
}

func (x *Execution) autoEnv(options proc.EnvOptions) proc.EnvOptions {
	if x.mode == approvedShell || x.inProjectSandbox() {
		options.UserPath = x.engine.UserPath
	}
	if x.route == RouteRead {
		options.Passthrough = nil
	}
	return options
}

func (x *Execution) projectEnv(vars []string) []string {
	vars = append(vars, "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_OPTIONAL_LOCKS=0")
	if cache := x.engine.CacheDir; cache != "" {
		vars = append(vars, "GOCACHE="+filepath.Join(cache, "go-build"),
			"XDG_CACHE_HOME="+filepath.Join(cache, "xdg"), "npm_config_cache="+filepath.Join(cache, "npm"))
	}
	if x.mode == projectSandbox {
		vars = append(vars, "npm_config_fetch_retries=0")
	}
	return vars
}

func UVMarkers(cache string) []string {
	markers := make([]string, uvSourceCaches)
	for i := range markers {
		markers[i] = filepath.Join(cache, "xdg", "uv", fmt.Sprintf("sdists-v%d", i+1), ".git")
	}
	return markers
}

func (x *Execution) sandboxSpec(argv, vars []string) sandbox.Spec {
	spec := sandbox.Spec{
		Tier: sandbox.TierA, Argv: slices.Clone(argv), Dir: x.engine.Options.Dir,
		Env: vars, ReadRoots: append([]string{x.engine.Options.Dir}, x.engine.ReadRoots...),
		Local: true,
	}
	if x.inProjectSandbox() {
		spec.WriteRoots = slices.Clone(x.writeRoots)
		spec.Local = x.mode == projectSandbox
		spec.LocalServer = spec.Local
		if x.engine.CacheDir != "" {
			spec.GitMarkers = UVMarkers(x.engine.CacheDir)
		}
	}
	return spec
}

var (
	deniedMessages  = []string{"operation not permitted", "eperm"}
	offlineMessages = []string{"could not resolve host", "nodename nor servname", "no such host", "enotfound", "eai_again",
		"name resolution", "name or service not known"}
)

func (x *Execution) sandboxHint(r *proc.Result) string {
	if !x.inProjectSandbox() {
		return ""
	}
	text := string(r.Stderr)
	if slices.ContainsFunc(r.Stages, func(s proc.Stage) bool { return s.ExitCode != 0 }) {
		text += "\n" + string(r.Stdout)
	}
	text = strings.ToLower(text)
	mentions := func(messages []string) bool {
		return slices.ContainsFunc(messages, func(m string) bool { return strings.Contains(text, m) })
	}
	switch {
	case x.mode == projectNetwork && mentions(deniedMessages):
		return `[The project sandbox may have stopped this command; if so, call shell again with access "full".]`
	case x.mode == projectSandbox && (mentions(deniedMessages) || mentions(offlineMessages)):
		return `[The project sandbox may have stopped this command; if so, call shell again with access "network" or "full".]`
	}
	return ""
}
