package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/termui"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// DoctorStatus is the severity of one diagnostic check.
type DoctorStatus string

const (
	DoctorOK      DoctorStatus = "ok"
	DoctorWarning DoctorStatus = "warning"
	DoctorProblem DoctorStatus = "problem"
)

// DoctorCheck is one structured diagnostic result suitable for CLI and TUI rendering.
type DoctorCheck struct {
	Group    string       `json:"group"`
	ID       string       `json:"id"`
	Name     string       `json:"name"`
	Status   DoctorStatus `json:"status"`
	Message  string       `json:"message"`
	NextStep string       `json:"next_step,omitempty"`
}

// DoctorSummary counts checks by severity.
type DoctorSummary struct {
	OK       int `json:"ok"`
	Warnings int `json:"warnings"`
	Problems int `json:"problems"`
}

// DoctorReport is the structured result of RunDoctor.
type DoctorReport struct {
	Platform string        `json:"platform"`
	Summary  DoctorSummary `json:"summary"`
	Checks   []DoctorCheck `json:"checks"`
	// Notes are header lines about how the run behaved (for example that
	// secret helpers were executed). They are rendered by FormatDoctorText
	// and a TUI view, and are not part of the JSON shape.
	Notes []string `json:"-"`
}

// HostPrivileges describes the current process's Unix privilege state.
// On non-Unix platforms EUID is -1 and InDockerGroup is false.
type HostPrivileges struct {
	EUID          int
	InDockerGroup bool
}

// DoctorOptions overrides host probes for tests or alternative environments.
// Zero fields use the live host.
type DoctorOptions struct {
	ConfigDir     string
	HomeDir       string
	OS            string
	Arch          string
	SandboxStatus func() sandbox.Status
	Privileges    func() HostPrivileges
	SocketProbe   func(path string) bool
	LookPath      func(name string) (string, error)
	TrustedPath   func() []string
	Resolver      *config.Resolver
	// TCPProbe reports whether something accepts TCP connections on addr
	// (host:port on localhost). Nil uses a short-timeout dial.
	TCPProbe func(addr string) bool
	// NoResolve skips secret_ref resolution, so no exec:// or keychain://
	// helper runs.
	NoResolve bool
}

func init() {
	rootCmd.AddCommand(newDoctorCmd())
}

func newDoctorCmd() *cobra.Command {
	var asJSON, noResolve bool

	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Run runtime security, sandbox, permission, and secret diagnostics",
		Long: `Inspect sandbox confinement, effective sandbox mode, privilege, container
socket and container TCP API exposure, config and state file permissions
(config.yaml, authority.key, state.db, audit.jsonl), the security policy hash,
configured secret_ref resolution, and trusted PATH binaries.

Resolving secret_refs runs the configured exec:// and keychain:// helpers;
pass --no-resolve to skip resolution. Secret values and their lengths are
never printed.

Exits 0 when no problems are found (even with warnings), or 1 when any problem
is detected.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			report := RunDoctor(cmd.Context(), DoctorOptions{NoResolve: noResolve})
			if asJSON {
				data, err := FormatDoctorJSON(report)
				if err != nil {
					return err
				}
				if _, err := cmd.OutOrStdout().Write(data); err != nil {
					return err
				}
			} else {
				useColor := shouldUseDoctorColor(cmd.OutOrStdout())
				if _, err := fmt.Fprint(cmd.OutOrStdout(), FormatDoctorText(report, useColor)); err != nil {
					return err
				}
			}
			if report.Summary.Problems > 0 {
				return fmt.Errorf("doctor found %d problem(s)", report.Summary.Problems)
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&asJSON, "json", false, "output structured diagnostics as JSON")
	cmd.Flags().BoolVar(&noResolve, "no-resolve", false, "do not resolve secret_refs (runs no exec:// or keychain:// helpers)")
	return cmd
}

// RunDoctor executes all runtime diagnostic checks and returns a structured
// report. Every dynamic string is masked and terminal-sanitized so CLI and TUI
// callers can render checks safely.
func RunDoctor(ctx context.Context, opts DoctorOptions) DoctorReport {
	if ctx == nil {
		ctx = context.Background()
	}
	goos := opts.OS
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := opts.Arch
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	homeDir := opts.HomeDir
	if homeDir == "" {
		homeDir, _ = os.UserHomeDir()
	}
	cfgDir := opts.ConfigDir
	if cfgDir == "" {
		if homeDir != "" {
			cfgDir = filepath.Join(homeDir, config.DirName)
		} else {
			cfgDir, _ = config.Dir()
		}
	}
	sbProbe := opts.SandboxStatus
	if sbProbe == nil {
		sbProbe = func() sandbox.Status { return sandbox.Default().Status() }
	}
	privProbe := opts.Privileges
	if privProbe == nil {
		privProbe = detectHostPrivileges
	}
	sockProbe := opts.SocketProbe
	if sockProbe == nil {
		sockProbe = probeContainerSocket
	}
	lookPath := opts.LookPath
	if lookPath == nil {
		lookPath = proc.LookPath
	}
	trustedPath := opts.TrustedPath
	if trustedPath == nil {
		trustedPath = proc.TrustedPath
	}
	resolver := opts.Resolver
	if resolver == nil {
		resolver = config.NewResolver()
	}
	tcpProbe := opts.TCPProbe
	if tcpProbe == nil {
		tcpProbe = probeLocalTCP
	}

	report := DoctorReport{
		Platform: termui.SanitizeLine(goos + "/" + goarch),
	}
	if opts.NoResolve {
		report.Notes = []string{"secret_refs are not resolved (--no-resolve)"}
	} else {
		report.Notes = []string{"doctor runs configured exec:// and keychain:// helpers to verify them (--no-resolve skips this)"}
	}
	clean := func(s string) string {
		return shortenLine(termui.SanitizeLine(secrets.Mask(tildePath(homeDir, s))))
	}
	add := func(c DoctorCheck) {
		c.Group = termui.SanitizeLine(c.Group)
		c.ID = termui.SanitizeLine(c.ID)
		c.Name = termui.SanitizeLine(c.Name)
		c.Message = clean(c.Message)
		c.NextStep = clean(c.NextStep)
		switch c.Status {
		case DoctorOK:
			report.Summary.OK++
		case DoctorWarning:
			report.Summary.Warnings++
		case DoctorProblem:
			report.Summary.Problems++
		}
		report.Checks = append(report.Checks, c)
	}

	// Probe config directory/file up front so sandbox mode, policy, and secret
	// checks can inspect the validated config when available.
	cfg, cfgChecks, missing := checkConfigDirAndFile(cfgDir, goos)
	skipped := ""
	switch {
	case missing:
		skipped = "skipped (no config)"
	case cfg == nil:
		skipped = "skipped (config not loaded)"
	}

	// 1. Sandbox group.
	sbStatus := sbProbe()
	checkSandbox(add, sbStatus, cfg, goos, homeDir, privProbe(), sockProbe)
	add(checkContainerTCP(goos, sbStatus, tcpProbe))

	// 2. Configuration & State group.
	for _, c := range cfgChecks {
		add(c)
	}
	checkEnvPassthrough(add, cfg)
	add(checkStateFiles(cfgDir, goos))

	// 3. Security Policy group.
	checkSecurityPolicy(add, cfg, skipped)

	// 4. Secrets group.
	checkSecrets(ctx, add, cfg, resolver, skipped, opts.NoResolve)

	// 5. Trusted PATH group.
	add(checkTrustedPath(goos, lookPath, trustedPath))

	return report
}

func checkSandbox(
	add func(DoctorCheck),
	st sandbox.Status,
	cfg *config.Config,
	goos, homeDir string,
	privs HostPrivileges,
	sockProbe func(string) bool,
) {
	const group = "Sandbox"

	mech := st.Mechanism
	if mech == "" {
		mech = "none"
	}
	iMode := cfg.EffectiveSandboxMode(false)
	uMode := cfg.EffectiveSandboxMode(true)

	// Mechanism & version.
	if st.Available {
		label := mech
		if st.Version != "" {
			label = fmt.Sprintf("%s (%s)", mech, st.Version)
		}
		add(DoctorCheck{
			Group:   group,
			ID:      "sandbox.mechanism",
			Name:    "Mechanism",
			Status:  DoctorOK,
			Message: fmt.Sprintf("%s — Tier A confinement active", label),
		})
	} else {
		status := DoctorWarning
		if iMode == config.SandboxRequired {
			status = DoctorProblem
		}
		msg := fmt.Sprintf("%s unavailable — commands will run UNCONFINED", mech)
		if st.Reason != "" {
			msg = fmt.Sprintf("%s unavailable (%s) — commands will run UNCONFINED", mech, st.Reason)
		}
		var next string
		switch goos {
		case "linux":
			next = "Enable kernel Landlock (ABI v1+) or set sandbox: preferred in config.yaml for interactive use."
		case "darwin":
			next = "Ensure /usr/bin/sandbox-exec is present and executable, or set sandbox: preferred in config.yaml for interactive use."
		default:
			next = "Tier A OS sandboxing is unavailable on this platform; set sandbox: preferred for interactive use or run on Linux/macOS."
		}
		add(DoctorCheck{
			Group:    group,
			ID:       "sandbox.mechanism",
			Name:     "Mechanism",
			Status:   status,
			Message:  msg,
			NextStep: next,
		})
	}

	// Surface platform-reported warnings from sandbox.Status(). The macOS
	// note that ps, top and lsof cannot run is a functional limit, not an
	// exposure; the Tier A caveat below states it.
	for i, w := range st.Warnings {
		if strings.TrimSpace(w) == "" || (goos == "darwin" && strings.HasPrefix(w, darwinProcToolsWarning)) {
			continue
		}
		add(DoctorCheck{
			Group:    group,
			ID:       fmt.Sprintf("sandbox.warning.%d", i+1),
			Name:     "Sandbox warning",
			Status:   DoctorWarning,
			Message:  w,
			NextStep: sandboxWarningNextStep(w),
		})
	}

	// Effective sandbox mode.
	explicit := cfg != nil && cfg.Sandbox != ""
	src := "default"
	if explicit {
		src = "config"
	}
	modeMsg := fmt.Sprintf("interactive: %s (%s), unattended: %s (%s)", iMode, src, uMode, src)
	switch {
	case st.Available:
		add(DoctorCheck{
			Group:   group,
			ID:      "sandbox.mode",
			Name:    "Sandbox mode",
			Status:  DoctorOK,
			Message: modeMsg,
		})
	case iMode == config.SandboxRequired:
		add(DoctorCheck{
			Group:    group,
			ID:       "sandbox.mode",
			Name:     "Sandbox mode",
			Status:   DoctorProblem,
			Message:  modeMsg + " — Tier A commands will be refused while sandbox is unavailable",
			NextStep: "Enable the platform sandbox or set sandbox: preferred in config.yaml for interactive runs.",
		})
	case uMode == config.SandboxRequired:
		add(DoctorCheck{
			Group:    group,
			ID:       "sandbox.mode",
			Name:     "Sandbox mode",
			Status:   DoctorWarning,
			Message:  modeMsg + " — interactive runs UNCONFINED; unattended jobs will refuse Tier A",
			NextStep: "Enable the platform sandbox before running unattended/scheduled jobs, or set sandbox: preferred explicitly.",
		})
	default:
		add(DoctorCheck{
			Group:    group,
			ID:       "sandbox.mode",
			Name:     "Sandbox mode",
			Status:   DoctorWarning,
			Message:  modeMsg + " — interactive and unattended runs will execute UNCONFINED",
			NextStep: "Run on a host with Linux Landlock or macOS Seatbelt to restore Tier A confinement.",
		})
	}

	// Privileges (euid 0 / docker group) and reachable container sockets.
	reachable := findReachableContainerSockets(goos, homeDir, privs.EUID, sockProbe)
	var privWarnings []string
	if privs.EUID == 0 {
		privWarnings = append(privWarnings, "running as root (euid 0) ⇒ Tier A socket unconfined")
	}
	if privs.InDockerGroup {
		privWarnings = append(privWarnings, "docker group ⇒ Tier A socket unconfined")
	}

	switch {
	case len(privWarnings) > 0:
		msg := strings.Join(privWarnings, "; ")
		if len(reachable) > 0 {
			msg += "; reachable sockets: " + strings.Join(reachable, ", ")
		}
		add(DoctorCheck{
			Group:    group,
			ID:       "sandbox.privileges",
			Name:     "Privileges & sockets",
			Status:   DoctorWarning,
			Message:  msg,
			NextStep: "Run CvkeHarness as an unprivileged user outside the docker group, and use typed container tools for Docker access.",
		})
	case len(reachable) > 0:
		if goos == "darwin" && st.Available && st.Mechanism == "seatbelt" {
			add(DoctorCheck{
				Group:   group,
				ID:      "sandbox.privileges",
				Name:    "Privileges & sockets",
				Status:  DoctorOK,
				Message: fmt.Sprintf("not root, not in docker group; sockets present (%s) — blocked in Tier A by Seatbelt", strings.Join(reachable, ", ")),
			})
		} else {
			add(DoctorCheck{
				Group:    group,
				ID:       "sandbox.privileges",
				Name:     "Privileges & sockets",
				Status:   DoctorWarning,
				Message:  fmt.Sprintf("reachable container sockets (%s) may be accessible in Tier A", strings.Join(reachable, ", ")),
				NextStep: "Restrict container socket permissions or route container operations through typed tools (Tier B).",
			})
		}
	case goos == "windows":
		add(DoctorCheck{
			Group:   group,
			ID:      "sandbox.privileges",
			Name:    "Privileges & sockets",
			Status:  DoctorOK,
			Message: "Unix euid/docker-group socket checks do not apply on Windows",
		})
	default:
		add(DoctorCheck{
			Group:   group,
			ID:      "sandbox.privileges",
			Name:    "Privileges & sockets",
			Status:  DoctorOK,
			Message: "not root, not in docker group, no reachable container sockets",
		})
	}

	// Platform caveat: what Tier A cannot run.
	caveat := DoctorCheck{
		Group:  group,
		ID:     "sandbox.no_new_privs",
		Name:   "no_new_privs caveat",
		Status: DoctorOK,
	}
	switch goos {
	case "linux":
		caveat.Message = "Tier A sets PR_SET_NO_NEW_PRIVS; setuid helpers (such as ping) are unavailable in confined reads"
	case "darwin":
		caveat.ID = "sandbox.tier_a_caveat"
		caveat.Name = "Tier A caveat"
		caveat.Message = "ps, top and lsof cannot run in Tier A (setuid binaries and other processes' task information are blocked); run them as approved Tier B commands"
	default:
		caveat.Message = fmt.Sprintf("Linux Tier A sets PR_SET_NO_NEW_PRIVS (disabling setuid helpers like ping); not applicable on %s", goos)
	}
	add(caveat)
}

// darwinProcToolsWarning starts the macOS runner's Status().Warnings entry
// about process tools, which the Tier A caveat check restates.
const darwinProcToolsWarning = "ps, top and lsof are unavailable in Tier A"

// sandboxWarningNextStep picks an actionable next step for one
// Status().Warnings entry.
func sandboxWarningNextStep(w string) string {
	switch {
	case strings.Contains(w, "command lines"):
		return "Never pass secrets as command-line arguments; use secret_refs and environment variables."
	case strings.Contains(w, "localhost TCP"):
		return "Keep unauthenticated services (such as a container-engine TCP API) off localhost, or require authentication."
	default:
		return "Review sandbox confinement settings or host kernel capabilities."
	}
}

// containerTCPAddrs are the Docker/Podman TCP API ports (plain and TLS) on
// both loopback addresses.
var containerTCPAddrs = []string{"127.0.0.1:2375", "127.0.0.1:2376", "[::1]:2375", "[::1]:2376"}

// checkContainerTCP warns when a container-engine API port accepts
// connections on localhost. Neither Tier A sandbox confines outbound TCP, so
// a confined command could drive the engine (and through it, the host).
func checkContainerTCP(goos string, st sandbox.Status, probe func(string) bool) DoctorCheck {
	var open []string
	for _, addr := range containerTCPAddrs {
		if probe(addr) {
			open = append(open, addr)
		}
	}
	c := DoctorCheck{
		Group:  "Sandbox",
		ID:     "sandbox.container_tcp",
		Name:   "Container TCP API",
		Status: DoctorOK,
	}
	if len(open) == 0 {
		c.Message = "nothing listening on localhost ports 2375 or 2376"
		return c
	}
	reach := "Tier A does not confine localhost TCP, so confined commands can reach it"
	if !st.Available || goos == "windows" {
		reach = "any command the agent runs can reach it"
	}
	c.Status = DoctorWarning
	c.Message = fmt.Sprintf("something is listening on %s (container-engine API port); %s", strings.Join(open, ", "), reach)
	c.NextStep = "Turn off the engine's TCP listener and use its Unix socket, or require TLS client certificates on 2376."
	return c
}

func probeLocalTCP(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func findReachableContainerSockets(goos, homeDir string, euid int, probe func(string) bool) []string {
	if goos == "windows" {
		return nil
	}
	candidates := []string{
		"/var/run/docker.sock",
		"/run/podman/podman.sock",
	}
	if euid >= 0 {
		uidStr := strconv.Itoa(euid)
		candidates = append(candidates,
			"/run/user/"+uidStr+"/docker.sock",
			"/run/user/"+uidStr+"/podman/podman.sock",
		)
	}
	if homeDir != "" {
		candidates = append(candidates,
			filepath.Join(homeDir, ".docker", "run", "docker.sock"),
			filepath.Join(homeDir, ".colima", "default", "docker.sock"),
			filepath.Join(homeDir, ".orbstack", "run", "docker.sock"),
			filepath.Join(homeDir, ".rd", "docker.sock"),
		)
		if goos == "darwin" {
			candidates = append(candidates,
				filepath.Join(homeDir, "Library", "Containers", "com.docker.docker", "Data", "docker.raw.sock"),
			)
		}
	}

	var reachable []string
	seen := map[string]bool{}
	for _, p := range candidates {
		if !probe(p) {
			continue
		}
		key := p
		if real, err := filepath.EvalSymlinks(p); err == nil && real != "" {
			key = real
		}
		if !seen[key] {
			seen[key] = true
			reachable = append(reachable, p)
		}
	}
	return reachable
}

// checkConfigDirAndFile returns the loaded config (nil when unavailable),
// the Configuration checks, and whether config.yaml is missing. A missing
// config is one cause and yields one warning, not one per dependent check.
func checkConfigDirAndFile(cfgDir, goos string) (cfg *config.Config, checks []DoctorCheck, missing bool) {
	const group = "Configuration & State"
	cfgPath := config.PathIn(cfgDir)

	dirErr := config.CheckDirPermissions(cfgDir)
	dirCheck := configDirCheck(cfgDir, goos, dirErr)
	fileErr := config.CheckFilePermissions(cfgPath)
	if errors.Is(fileErr, os.ErrNotExist) {
		notFound := DoctorCheck{
			Group:    group,
			ID:       "config.file",
			Name:     "Config",
			Status:   DoctorWarning,
			Message:  cfgPath + " not found",
			NextStep: "cvkeharness config init",
		}
		// A healthy or absent directory adds nothing to "not found".
		if dirCheck.Status != DoctorProblem {
			return nil, []DoctorCheck{notFound}, true
		}
		return nil, []DoctorCheck{dirCheck, notFound}, true
	}

	if fileErr != nil {
		msg, next := splitPermError(fileErr.Error(), fmt.Sprintf("chmod 600 %s", cfgPath))
		return nil, []DoctorCheck{dirCheck, {
			Group:    group,
			ID:       "config.file",
			Name:     "Config file",
			Status:   DoctorProblem,
			Message:  msg,
			NextStep: next,
		}}, false
	}

	// Permissions on config.yaml are valid; decode and validate even if the
	// config dir had a separate permission problem so all checks run.
	loaded, loadErr := loadConfigFile(cfgPath)
	if loadErr != nil {
		msg, next := describeConfigError(cfgPath, loadErr)
		return nil, []DoctorCheck{dirCheck, {
			Group:    group,
			ID:       "config.file",
			Name:     "Config file",
			Status:   DoctorProblem,
			Message:  msg,
			NextStep: next,
		}}, false
	}
	desc := fmt.Sprintf("%s (owner-only 0600, schema v%d)", cfgPath, loaded.Version)
	if goos == "windows" {
		desc = fmt.Sprintf("%s (valid, schema v%d)", cfgPath, loaded.Version)
	}
	return loaded, []DoctorCheck{dirCheck, {
		Group:   group,
		ID:      "config.file",
		Name:    "Config file",
		Status:  DoctorOK,
		Message: desc,
	}}, false
}

func configDirCheck(cfgDir, goos string, dirErr error) DoctorCheck {
	c := DoctorCheck{Group: "Configuration & State", ID: "config.dir", Name: "Config directory"}
	switch {
	case dirErr == nil:
		c.Status = DoctorOK
		c.Message = cfgDir + " (owner-only 0700)"
		if goos == "windows" {
			c.Message = cfgDir + " (exists)"
		}
	case errors.Is(dirErr, os.ErrNotExist):
		c.Status = DoctorWarning
		c.Message = fmt.Sprintf("config directory %s does not exist", cfgDir)
		c.NextStep = "cvkeharness config init"
	default:
		c.Status = DoctorProblem
		c.Message, c.NextStep = splitPermError(dirErr.Error(), fmt.Sprintf("chmod 700 %s", cfgDir))
	}
	return c
}

// v1Hint is the sentence the config package appends when the unknown
// top-level fields look like a v1 config.yaml.
const v1Hint = "does not read v1 configuration"

var unknownTopLevelRE = regexp.MustCompile(`^(\d+) unknown top-level (fields?) \((.*)\)$`)

// describeConfigError turns a config load error into one short line. It
// reuses the config package's message, which never echoes secret values,
// and only reshapes it: the path prefix is dropped, an unknown-fields list
// is shown as "N unknown fields, e.g. a, b, c", and a v1 file gets the
// v1-specific next step.
func describeConfigError(cfgPath string, err error) (msg, next string) {
	detail := strings.TrimPrefix(err.Error(), cfgPath+": ")
	v1 := false
	if i := strings.Index(detail, v1Hint); i >= 0 {
		v1 = true
		// Cut the whole hint sentence ("... CvkeHarness v2 does not read ...").
		if j := strings.LastIndex(detail[:i], ". "); j >= 0 {
			detail = detail[:j]
		}
	}
	if strings.Contains(detail, "unsupported config schema version 1 ") {
		v1 = true
	}
	if m := unknownTopLevelRE.FindStringSubmatch(detail); m != nil {
		examples := strings.Split(m[3], ", ")
		for i, e := range examples {
			if u, err := strconv.Unquote(e); err == nil {
				examples[i] = u
			}
		}
		n, _ := strconv.Atoi(m[1])
		label := "unknown field"
		if m[2] == "fields" {
			label = "unknown fields"
		}
		if n > len(examples) {
			detail = fmt.Sprintf("%d %s, e.g. %s", n, label, strings.Join(examples, ", "))
		} else {
			detail = fmt.Sprintf("%d %s: %s", n, label, strings.Join(examples, ", "))
		}
	}
	msg = fmt.Sprintf("%s is not a valid v2 config (%s)", cfgPath, truncateRunes(detail, maxConfigDetail))
	if v1 {
		return msg, "v2 does not read v1 configuration: move this file aside, then run cvkeharness config init"
	}
	return msg, fmt.Sprintf("Fix %s, then re-run cvkeharness doctor.", cfgPath)
}

// maxConfigDetail bounds the config error shown inside the config check.
const maxConfigDetail = 160

func loadConfigFile(path string) (*config.Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open config file %s: %w", path, err)
	}
	defer f.Close()

	const maxBytes = 1 << 20
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read config file %s: %w", path, err)
	}
	if len(data) > maxBytes {
		return nil, fmt.Errorf("config file %s exceeds %d byte limit", path, maxBytes)
	}
	return config.DecodeStrict(data, path)
}

// checkEnvPassthrough reports env_passthrough entries that are allowed but
// deserve attention (proxy variables, daemon selectors).
func checkEnvPassthrough(add func(DoctorCheck), cfg *config.Config) {
	for _, w := range cfg.EnvPassthroughWarnings() {
		name, _, _ := strings.Cut(w, ":")
		name = strings.TrimSpace(name)
		add(DoctorCheck{
			Group:    "Configuration & State",
			ID:       "config.env_passthrough." + name,
			Name:     "Env passthrough",
			Status:   DoctorWarning,
			Message:  w,
			NextStep: fmt.Sprintf("Remove %s from env_passthrough unless Tier B commands need it.", name),
		})
	}
}

// stateFiles are the files the authority keeps beside state.db: the grant
// HMAC key (authority/key.go) and the JSONL audit fallback
// (authority/audit.go). Each is checked only if present.
var stateFiles = []string{"authority.key", "state.db", "audit.jsonl"}

func checkStateFiles(cfgDir, goos string) DoctorCheck {
	c := DoctorCheck{Group: "Configuration & State", ID: "state.files", Name: "State files", Status: DoctorOK}
	var okItems, problems, fixes []string
	for _, name := range stateFiles {
		path := filepath.Join(cfgDir, name)
		err := config.CheckFilePermissions(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			cleaned := strings.Replace(err.Error(), "config file ", name+" ", 1)
			msg, next := splitPermError(cleaned, fmt.Sprintf("chmod 600 %s", path))
			problems = append(problems, msg)
			fixes = append(fixes, next)
			continue
		}
		if goos == "windows" {
			okItems = append(okItems, name+" (present)")
		} else {
			okItems = append(okItems, name+" (0600)")
		}
	}
	switch {
	case len(problems) > 0:
		c.Status = DoctorProblem
		c.Message = strings.Join(problems, "; ")
		c.NextStep = strings.Join(fixes, "; ")
	case len(okItems) == 0:
		c.Message = "none present yet (authority.key, state.db, audit.jsonl)"
	default:
		c.Message = strings.Join(okItems, ", ")
	}
	return c
}

func checkSecurityPolicy(add func(DoctorCheck), cfg *config.Config, skipped string) {
	c := DoctorCheck{Group: "Security Policy", ID: "policy.effective", Name: "Effective policy", Status: DoctorOK}
	if cfg == nil {
		c.Message = skipped
		add(c)
		return
	}
	pol, err := cfg.EffectiveSecurity()
	if err != nil {
		c.Status = DoctorProblem
		c.Message = err.Error()
		c.NextStep = "Fix the security: section of config.yaml."
	} else {
		c.Message = fmt.Sprintf("%s (policy_hash: %s)", pol.Summary(), pol.Hash)
	}
	add(c)
}

type namedSecretRef struct {
	field string
	ref   config.SecretRef
}

func collectSecretRefs(cfg *config.Config) []namedSecretRef {
	if cfg == nil {
		return nil
	}
	connIDs := make([]string, 0, len(cfg.Connections))
	for id := range cfg.Connections {
		connIDs = append(connIDs, id)
	}
	sort.Strings(connIDs)

	var refs []namedSecretRef
	for _, id := range connIDs {
		conn := cfg.Connections[id]
		if !conn.APIKey.IsZero() {
			refs = append(refs, namedSecretRef{
				field: "connections." + id + ".api_key",
				ref:   conn.APIKey,
			})
		}
		if !conn.AuthFile.IsZero() {
			refs = append(refs, namedSecretRef{
				field: "connections." + id + ".auth_file",
				ref:   conn.AuthFile,
			})
		}
	}
	if !cfg.Tools.TavilyAPIKey.IsZero() {
		refs = append(refs, namedSecretRef{
			field: "tools.tavily_api_key",
			ref:   cfg.Tools.TavilyAPIKey,
		})
	}
	return refs
}

func checkSecrets(ctx context.Context, add func(DoctorCheck), cfg *config.Config, resolver *config.Resolver, skipped string, noResolve bool) {
	const group = "Secrets"
	if cfg == nil {
		add(DoctorCheck{
			Group:   group,
			ID:      "secrets.refs",
			Name:    "Secret references",
			Status:  DoctorOK,
			Message: skipped,
		})
		return
	}
	refs := collectSecretRefs(cfg)
	if len(refs) == 0 {
		add(DoctorCheck{
			Group:   group,
			ID:      "secrets.refs",
			Name:    "Secret references",
			Status:  DoctorOK,
			Message: "no secret_ref entries configured",
		})
		return
	}

	for _, item := range refs {
		display := item.ref.SafeDisplay()
		if noResolve {
			add(DoctorCheck{
				Group:   group,
				ID:      "secrets." + item.field,
				Name:    item.field,
				Status:  DoctorOK,
				Message: display + " not checked (--no-resolve)",
			})
			continue
		}
		_, err := resolver.Resolve(ctx, item.ref)
		if err != nil {
			detail := strings.TrimPrefix(err.Error(), display+": ")
			if before, _, ok := strings.Cut(detail, "; "); ok {
				detail = before
			}
			add(DoctorCheck{
				Group:    group,
				ID:       "secrets." + item.field,
				Name:     item.field,
				Status:   DoctorProblem,
				Message:  fmt.Sprintf("%s failed to resolve: %s", display, detail),
				NextStep: secretNextStep(item.ref),
			})
			continue
		}
		// The value is discarded unseen; not even its length is reported.
		add(DoctorCheck{
			Group:   group,
			ID:      "secrets." + item.field,
			Name:    item.field,
			Status:  DoctorOK,
			Message: display + " resolves",
		})
	}
}

func secretNextStep(ref config.SecretRef) string {
	kind, err := ref.Kind()
	if err != nil {
		return "Replace it with a valid secret_ref (env://, file://, exec://, or keychain://)."
	}
	switch kind {
	case config.SecretRefEnv:
		if v := strings.TrimPrefix(string(ref), "env://"); v != "" && v != string(ref) {
			return fmt.Sprintf("Export %s in the environment or switch to file:// or keychain://.", termui.SanitizeLine(v))
		}
		return "Export the referenced environment variable or switch to file://."
	case config.SecretRefFile:
		return "Ensure the secret file exists, is non-empty, and has mode 0600 or 0400."
	case config.SecretRefExec:
		return "Verify the exec:// helper binary exists, is executable, and prints the secret within 5s."
	case config.SecretRefKeychain:
		return "Add the generic password item to your macOS Keychain or switch to file:// or env://."
	default:
		return "Check the secret_ref configuration in config.yaml."
	}
}

func checkTrustedPath(goos string, lookPath func(string) (string, error), trustedPath func() []string) DoctorCheck {
	const group = "Trusted PATH"
	var required, optional []string
	if goos == "windows" {
		required = []string{"cmd", "where"}
		optional = []string{"powershell"}
	} else {
		required = []string{"sh", "cat", "ls", "grep", "find"}
		optional = []string{"git"}
	}

	var found, missingReq, missingOpt []string
	for _, bin := range required {
		if p, err := lookPath(bin); err == nil {
			found = append(found, bin+"="+p)
		} else {
			missingReq = append(missingReq, bin)
		}
	}
	for _, bin := range optional {
		if p, err := lookPath(bin); err == nil {
			found = append(found, bin+"="+p)
		} else {
			missingOpt = append(missingOpt, bin)
		}
	}

	pathList := strings.Join(trustedPath(), string(os.PathListSeparator))
	if len(missingReq) > 0 {
		msg := fmt.Sprintf("missing core binaries: %s", strings.Join(missingReq, ", "))
		if len(found) > 0 {
			msg += " (found: " + strings.Join(found, ", ") + ")"
		}
		return DoctorCheck{
			Group:    group,
			ID:       "path.binaries",
			Name:     "Core binaries",
			Status:   DoctorProblem,
			Message:  msg,
			NextStep: fmt.Sprintf("Install %s into a trusted PATH directory (%s).", strings.Join(missingReq, ", "), pathList),
		}
	}
	if len(missingOpt) > 0 {
		return DoctorCheck{
			Group:    group,
			ID:       "path.binaries",
			Name:     "Core binaries",
			Status:   DoctorWarning,
			Message:  fmt.Sprintf("%s (optional missing: %s)", strings.Join(found, ", "), strings.Join(missingOpt, ", ")),
			NextStep: fmt.Sprintf("Install %s into a trusted PATH directory (%s) if needed.", strings.Join(missingOpt, ", "), pathList),
		}
	}
	return DoctorCheck{
		Group:   group,
		ID:      "path.binaries",
		Name:    "Core binaries",
		Status:  DoctorOK,
		Message: strings.Join(found, ", "),
	}
}

func splitPermError(errMsg, fallbackFix string) (msg, next string) {
	if before, after, ok := strings.Cut(errMsg, "; fix with: "); ok {
		return strings.TrimSpace(before), strings.TrimSpace(after)
	}
	if before, after, ok := strings.Cut(errMsg, "; fix ownership with: "); ok {
		return strings.TrimSpace(before), strings.TrimSpace(after)
	}
	if before, after, ok := strings.Cut(errMsg, "; "); ok {
		return strings.TrimSpace(before), strings.TrimSpace(after)
	}
	return strings.TrimSpace(errMsg), fallbackFix
}

// tildePath shows paths under home as ~/... so output can be shared without
// the operator's home directory. Only whole path components match: home
// must be followed by a separator, the end of s, or a non-path character.
func tildePath(home, s string) string {
	home = strings.TrimRight(home, `/\`)
	if home == "" || s == "" || !strings.Contains(s, home) {
		return s
	}
	var b strings.Builder
	for {
		i := strings.Index(s, home)
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		rest := s[i+len(home):]
		atStart := i == 0 || !isPathByte(s[i-1])
		atEnd := rest == "" || rest[0] == '/' || rest[0] == '\\' || !isPathByte(rest[0])
		b.WriteString(s[:i])
		if atStart && atEnd {
			b.WriteByte('~')
		} else {
			b.WriteString(home)
		}
		s = rest
	}
}

func isPathByte(c byte) bool {
	return c == '/' || c == '\\' || c == '.' || c == '-' || c == '_' || c == '~' ||
		('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || c >= 0x80
}

// maxDoctorLine bounds a check's message or next step so no dynamic input
// produces a runaway line.
const maxDoctorLine = 320

func shortenLine(s string) string { return truncateRunes(s, maxDoctorLine) }

func truncateRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

// FormatDoctorJSON encodes report as indented JSON followed by a newline.
func FormatDoctorJSON(report DoctorReport) ([]byte, error) {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// FormatDoctorText renders report as an aligned, grouped human-readable summary.
// When useColor is false, zero ANSI escape sequences are emitted.
func FormatDoctorText(report DoctorReport, useColor bool) string {
	var b strings.Builder
	b.WriteString("CvkeHarness Doctor (")
	b.WriteString(termui.SanitizeLine(report.Platform))
	b.WriteString(")\n")
	for _, note := range report.Notes {
		b.WriteString("Note: ")
		b.WriteString(termui.SanitizeLine(note))
		b.WriteByte('\n')
	}

	// Compute a consistent label width for clean alignment across groups.
	nameWidth := 0
	for _, c := range report.Checks {
		n := len(termui.SanitizeLine(c.Name))
		if n > nameWidth {
			nameWidth = n
		}
	}
	if nameWidth < 18 {
		nameWidth = 18
	}
	if nameWidth > 32 {
		nameWidth = 32
	}

	currentGroup := ""
	nextIndent := strings.Repeat(" ", 2+7+nameWidth+2)
	for _, c := range report.Checks {
		grp := termui.SanitizeLine(c.Group)
		if grp != currentGroup {
			b.WriteByte('\n')
			if useColor {
				b.WriteString("\x1b[1m")
				b.WriteString(grp)
				b.WriteString("\x1b[0m\n")
			} else {
				b.WriteString(grp)
				b.WriteByte('\n')
			}
			currentGroup = grp
		}

		name := termui.SanitizeLine(c.Name)
		msg := termui.SanitizeLine(c.Message)
		next := termui.SanitizeLine(c.NextStep)

		b.WriteString("  ")
		b.WriteString(formatDoctorBadge(c.Status, useColor))
		b.WriteByte(' ')
		b.WriteString(name)
		if pad := nameWidth - len(name); pad > 0 {
			b.WriteString(strings.Repeat(" ", pad))
		}
		b.WriteString("  ")
		b.WriteString(msg)
		b.WriteByte('\n')

		if c.Status != DoctorOK && next != "" {
			b.WriteString(nextIndent)
			b.WriteString("Next: ")
			b.WriteString(next)
			b.WriteByte('\n')
		}
	}

	b.WriteByte('\n')
	b.WriteString(fmt.Sprintf("Summary: %d ok, %d %s, %d %s\n",
		report.Summary.OK,
		report.Summary.Warnings, pluralize(report.Summary.Warnings, "warning", "warnings"),
		report.Summary.Problems, pluralize(report.Summary.Problems, "problem", "problems"),
	))
	return b.String()
}

func formatDoctorBadge(status DoctorStatus, useColor bool) string {
	var raw, code string
	switch status {
	case DoctorOK:
		raw, code = "[OK]  ", "\x1b[32m"
	case DoctorWarning:
		raw, code = "[WARN]", "\x1b[33m"
	case DoctorProblem:
		raw, code = "[FAIL]", "\x1b[31m"
	default:
		raw, code = "[????]", "\x1b[31m"
	}
	if !useColor {
		return raw
	}
	return code + raw + "\x1b[0m"
}

func pluralize(n int, singular, plural string) string {
	if n == 1 {
		return singular
	}
	return plural
}

func shouldUseDoctorColor(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" || strings.EqualFold(os.Getenv("TERM"), "dumb") {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}
