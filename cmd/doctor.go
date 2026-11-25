package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/termui"
	"github.com/glebenator/cvkeharness/securitypolicy"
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
}

func init() {
	rootCmd.AddCommand(newDoctorCmd())
}

func newDoctorCmd() *cobra.Command {
	var asJSON bool

	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Run runtime security, sandbox, permission, and secret diagnostics",
		Long: `Inspect sandbox confinement, effective sandbox mode, privilege and container
socket exposure, config/state/HMAC file permissions, security policy hash and
deprecations, configured secret_ref resolution, and trusted PATH binaries.

Exits 0 when no problems are found (even with warnings), or 1 when any problem
is detected.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			report := RunDoctor(cmd.Context(), DoctorOptions{})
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

	report := DoctorReport{
		Platform: termui.SanitizeLine(goos + "/" + goarch),
	}
	add := func(c DoctorCheck) {
		c.Group = termui.SanitizeLine(c.Group)
		c.ID = termui.SanitizeLine(c.ID)
		c.Name = termui.SanitizeLine(c.Name)
		c.Message = termui.SanitizeLine(secrets.Mask(c.Message))
		c.NextStep = termui.SanitizeLine(secrets.Mask(c.NextStep))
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
	cfg, dirCheck, fileCheck := checkConfigDirAndFile(cfgDir, goos)

	// 1. Sandbox group.
	sbStatus := sbProbe()
	checkSandbox(add, sbStatus, cfg, goos, homeDir, privProbe(), sockProbe)

	// 2. Configuration & State group.
	add(dirCheck)
	add(fileCheck)
	add(checkStateAndHMAC(cfgDir, goos))

	// 3. Security Policy group.
	checkSecurityPolicy(add, cfg)

	// 4. Secrets group.
	checkSecrets(ctx, add, cfg, resolver)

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

	// Surface platform-reported warnings from sandbox.Status().
	for i, w := range st.Warnings {
		if strings.TrimSpace(w) == "" {
			continue
		}
		add(DoctorCheck{
			Group:    group,
			ID:       fmt.Sprintf("sandbox.warning.%d", i+1),
			Name:     "Sandbox warning",
			Status:   DoctorWarning,
			Message:  w,
			NextStep: "Review sandbox confinement settings or host kernel capabilities.",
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

	// no_new_privs / setuid helpers caveat.
	var nnpMsg string
	switch goos {
	case "linux":
		nnpMsg = "Tier A sets PR_SET_NO_NEW_PRIVS; setuid helpers (such as ping) are unavailable in confined reads"
	case "darwin":
		nnpMsg = "Seatbelt blocks setuid escalation in Tier A; setuid helpers (such as ps or ping) fail in confined reads (Linux uses PR_SET_NO_NEW_PRIVS)"
	default:
		nnpMsg = fmt.Sprintf("Linux Tier A sets PR_SET_NO_NEW_PRIVS (disabling setuid helpers like ping); not applicable on %s", goos)
	}
	add(DoctorCheck{
		Group:   group,
		ID:      "sandbox.no_new_privs",
		Name:    "no_new_privs caveat",
		Status:  DoctorOK,
		Message: nnpMsg,
	})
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

func checkConfigDirAndFile(cfgDir, goos string) (*config.Config, DoctorCheck, DoctorCheck) {
	const group = "Configuration & State"
	cfgPath := config.PathIn(cfgDir)

	var dirCheck DoctorCheck
	dirErr := config.CheckDirPermissions(cfgDir)
	switch {
	case dirErr == nil:
		desc := cfgDir + " (owner-only 0700)"
		if goos == "windows" {
			desc = cfgDir + " (exists)"
		}
		dirCheck = DoctorCheck{
			Group:   group,
			ID:      "config.dir",
			Name:    "Config directory",
			Status:  DoctorOK,
			Message: desc,
		}
	case errors.Is(dirErr, os.ErrNotExist):
		dirCheck = DoctorCheck{
			Group:    group,
			ID:       "config.dir",
			Name:     "Config directory",
			Status:   DoctorWarning,
			Message:  fmt.Sprintf("config directory %s does not exist", cfgDir),
			NextStep: fmt.Sprintf("Create it with mode 0700: mkdir -m 700 %s", cfgDir),
		}
	default:
		msg, next := splitPermError(dirErr.Error(), fmt.Sprintf("chmod 700 %s", cfgDir))
		dirCheck = DoctorCheck{
			Group:    group,
			ID:       "config.dir",
			Name:     "Config directory",
			Status:   DoctorProblem,
			Message:  msg,
			NextStep: next,
		}
	}

	var (
		cfg       *config.Config
		fileCheck DoctorCheck
	)
	fileErr := config.CheckFilePermissions(cfgPath)
	switch {
	case errors.Is(fileErr, os.ErrNotExist):
		fileCheck = DoctorCheck{
			Group:    group,
			ID:       "config.file",
			Name:     "Config file",
			Status:   DoctorWarning,
			Message:  fmt.Sprintf("config file %s not found", cfgPath),
			NextStep: fmt.Sprintf("Create %s (mode 0600) or migrate a v1 config with: cvkeharness config migrate-secrets", cfgPath),
		}
	case fileErr != nil:
		msg, next := splitPermError(fileErr.Error(), fmt.Sprintf("chmod 600 %s", cfgPath))
		fileCheck = DoctorCheck{
			Group:    group,
			ID:       "config.file",
			Name:     "Config file",
			Status:   DoctorProblem,
			Message:  msg,
			NextStep: next,
		}
	default:
		// Permissions on config.yaml are valid; decode and validate even if
		// config dir had a separate permission problem so all checks run.
		loaded, loadErr := loadConfigFile(cfgPath)
		if loadErr != nil {
			fileCheck = DoctorCheck{
				Group:    group,
				ID:       "config.file",
				Name:     "Config file",
				Status:   DoctorProblem,
				Message:  loadErr.Error(),
				NextStep: fmt.Sprintf("Fix %s or run: cvkeharness config migrate-secrets", cfgPath),
			}
		} else {
			cfg = loaded
			desc := fmt.Sprintf("%s (owner-only 0600, schema v%d)", cfgPath, cfg.Version)
			if goos == "windows" {
				desc = fmt.Sprintf("%s (valid, schema v%d)", cfgPath, cfg.Version)
			}
			fileCheck = DoctorCheck{
				Group:   group,
				ID:      "config.file",
				Name:    "Config file",
				Status:  DoctorOK,
				Message: desc,
			}
		}
	}

	return cfg, dirCheck, fileCheck
}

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

func checkStateAndHMAC(cfgDir, goos string) DoctorCheck {
	const group = "Configuration & State"
	targets := []struct {
		label string
		path  string
	}{
		{"hmac.key", filepath.Join(cfgDir, "hmac.key")},
		{"state.db", filepath.Join(cfgDir, "state.db")},
	}

	var okItems, problems, fixes []string
	for _, t := range targets {
		err := config.CheckFilePermissions(t.path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			cleaned := strings.Replace(err.Error(), "config file ", t.label+" ", 1)
			msg, next := splitPermError(cleaned, fmt.Sprintf("chmod 600 %s", t.path))
			problems = append(problems, msg)
			fixes = append(fixes, next)
			continue
		}
		if goos == "windows" {
			okItems = append(okItems, t.label+" (present)")
		} else {
			okItems = append(okItems, t.label+" (0600)")
		}
	}

	if len(problems) > 0 {
		return DoctorCheck{
			Group:    group,
			ID:       "state.files",
			Name:     "State & HMAC key",
			Status:   DoctorProblem,
			Message:  strings.Join(problems, "; "),
			NextStep: strings.Join(fixes, "; "),
		}
	}
	if len(okItems) == 0 {
		return DoctorCheck{
			Group:   group,
			ID:      "state.files",
			Name:    "State & HMAC key",
			Status:  DoctorOK,
			Message: fmt.Sprintf("not yet initialized in %s (hmac.key and state.db will be created 0600 on first run)", cfgDir),
		}
	}
	return DoctorCheck{
		Group:   group,
		ID:      "state.files",
		Name:    "State & HMAC key",
		Status:  DoctorOK,
		Message: strings.Join(okItems, ", "),
	}
}

func checkSecurityPolicy(add func(DoctorCheck), cfg *config.Config) {
	const group = "Security Policy"
	var pol securitypolicy.EffectivePolicy
	if cfg != nil {
		pol = cfg.Policy()
		add(DoctorCheck{
			Group:   group,
			ID:      "policy.effective",
			Name:    "Effective policy",
			Status:  DoctorOK,
			Message: fmt.Sprintf("%s (policy_hash: %s)", pol.Summary(), pol.Hash),
		})
	} else {
		pol, _ = securitypolicy.Resolve(nil)
		add(DoctorCheck{
			Group:    group,
			ID:       "policy.effective",
			Name:     "Effective policy",
			Status:   DoctorWarning,
			Message:  fmt.Sprintf("default %s (policy_hash: %s; config.yaml not loaded)", pol.Summary(), pol.Hash),
			NextStep: "Create or fix config.yaml so your operator security policy is loaded.",
		})
	}

	deps := pol.Deprecations()
	if len(deps) == 0 {
		add(DoctorCheck{
			Group:   group,
			ID:      "policy.deprecations",
			Name:    "Deprecations",
			Status:  DoctorOK,
			Message: "no deprecated security settings",
		})
		return
	}
	for _, d := range deps {
		add(DoctorCheck{
			Group:    group,
			ID:       "policy.deprecation." + d.Field,
			Name:     "Deprecation",
			Status:   DoctorWarning,
			Message:  fmt.Sprintf("security.%s (%s -> %s): %s", d.Field, d.From, d.To, d.Message),
			NextStep: fmt.Sprintf("Update security.%s in config.yaml to %s.", d.Field, d.To),
		})
	}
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

func checkSecrets(ctx context.Context, add func(DoctorCheck), cfg *config.Config, resolver *config.Resolver) {
	const group = "Secrets"
	if cfg == nil {
		add(DoctorCheck{
			Group:    group,
			ID:       "secrets.refs",
			Name:     "Secret references",
			Status:   DoctorWarning,
			Message:  "skipped because config.yaml could not be loaded",
			NextStep: "Fix or create config.yaml, then re-run cvkeharness doctor.",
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
		val, err := resolver.Resolve(ctx, item.ref)
		display := item.ref.SafeDisplay()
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
		// Never print or store val; only report its byte length.
		add(DoctorCheck{
			Group:   group,
			ID:      "secrets." + item.field,
			Name:    item.field,
			Status:  DoctorOK,
			Message: fmt.Sprintf("%s resolves (%d bytes)", display, len(val)),
		})
	}
}

func secretNextStep(ref config.SecretRef) string {
	kind, err := ref.Kind()
	if err != nil {
		return "Replace with a valid secret_ref (env://, file://, exec://, or keychain://) or run: cvkeharness config migrate-secrets"
	}
	switch kind {
	case config.SecretRefEnv:
		if v, ok := ref.EnvVar(); ok {
			return fmt.Sprintf("Export %s in the environment or switch to file:// or keychain://.", v)
		}
		return "Export the referenced environment variable or switch to file://."
	case config.SecretRefFile:
		if p, ok := ref.FilePath(); ok {
			return fmt.Sprintf("Ensure %s exists, is non-empty, and has mode 0600 or 0400 (chmod 600 %s).", p, p)
		}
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
