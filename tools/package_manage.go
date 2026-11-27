package tools

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/termui"
	"github.com/glebenator/cvkeharness/securitypolicy"
)

// Snapshotter takes a pre-change Btrfs root snapshot and returns its recovery ID.
type Snapshotter interface {
	Snapshot(ctx context.Context, label string) (id string, err error)
}

// PackageManageConfig supplies operator configuration. The zero value uses
// the local OS, fixed system search path and no snapshot backend.
//
// As a non-root user the transaction runs as one of two fixed shapes, so a
// sudoers rule names the binary sudo really runs:
//
//	sudo -n -- /usr/bin/systemd-inhibit --what=shutdown:sleep:idle ... -- /usr/bin/apt-get -y ...
//	sudo -n -- /usr/bin/apt-get -y ...   (where systemd-inhibit is missing; the card says so)
//
// (dnf alike). Non-interactive dpkg behaviour is passed as apt-get -o
// options. sudo resets the environment, so for debconf and needrestart to
// stay non-interactive add, for example:
//
//	Defaults!/usr/bin/apt-get,/usr/bin/systemd-inhibit env_keep += "DEBIAN_FRONTEND NEEDRESTART_MODE"
type PackageManageConfig struct {
	OutputBytes int
	TrustedPath []string
	GOOS        string
	Host        string
	Snapshotter Snapshotter
	// SudoArgv optionally supplies a trusted elevation adapter.
	SudoArgv func(proc.Tier, []string) ([]string, error)
}

type packageManageTool struct {
	cfg PackageManageConfig

	resolveSudo func(proc.Tier, []string) ([]string, error)
	euid        func() int
	btrfsRoot   func() bool

	planReviews
	apply chan struct{}
}

const (
	packageMaxArgs   = 32
	packageMaxName   = 128
	packagePlanCap   = 1 << 20
	packageReviewTTL = authority.MaxGrantTTL + time.Minute
)

var (
	errPackageRefusal = errors.New("unsafe package operation")
	errPackageParse   = errors.New("could not parse the dry run; nothing was changed")
	errPackageDrift   = errors.New("the package plan changed since it was reviewed; review it again")
	packageBinaryName = map[string]string{"apt": "apt-get", "dnf": "dnf", "brew": "brew"}

	packageName      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.+_-]*$`)
	aptPackageSpec   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.+_-]*(?::[a-zA-Z0-9][a-zA-Z0-9-]*)?(?:=[a-zA-Z0-9][a-zA-Z0-9.+_:~-]*)?$`)
	aptPackageName   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.+_-]*(?::[a-zA-Z0-9][a-zA-Z0-9-]*)?$`)
	brewPackageName  = regexp.MustCompile(`^(?:[a-zA-Z0-9][a-zA-Z0-9._-]*/[a-zA-Z0-9][a-zA-Z0-9._-]*/)?[a-zA-Z0-9][a-zA-Z0-9.+_@-]*$`)
	dnfVersionedName = regexp.MustCompile(`-[0-9]`)
	packageVersion   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.+_:~^,-]*$`)
	packageSize      = `[0-9]+(?:[.,][0-9]+)? ?[kKMGTPE]?(?:i?B)?`
)

type packageManageArgs struct {
	Action   string   `json:"action"`
	Packages []string `json:"packages"`
	Manager  string   `json:"manager"`
	All      bool     `json:"all"`
	Snapshot bool     `json:"snapshot"`
}

type packageOperation struct {
	packageManageArgs
	verb, binary string
}

type packageChange struct {
	Name     string `json:"name"`
	Arch     string `json:"arch,omitempty"`
	Action   string `json:"action"`
	Before   string `json:"from_version,omitempty"`
	After    string `json:"to_version,omitempty"`
	Origin   string `json:"origin,omitempty"`
	Download string `json:"download_size,omitempty"`
}

type packageCounts struct {
	Install     int `json:"install"`
	Upgrade     int `json:"upgrade"`
	Remove      int `json:"remove"`
	NotUpgraded int `json:"not_upgraded,omitempty"`
}

type packageManifest struct {
	Manager    string          `json:"manager"`
	Verb       string          `json:"verb"`
	Candidates bool            `json:"upgrade_candidates,omitempty"`
	Packages   []packageChange `json:"packages"`
	Counts     packageCounts   `json:"counts"`
	Download   string          `json:"download_size,omitempty"`

	essentialRemoval bool
}

func NewPackageManage(cfg PackageManageConfig) Tool {
	if cfg.GOOS == "" {
		cfg.GOOS = runtime.GOOS
	}
	if cfg.Host == "" {
		cfg.Host, _ = os.Hostname()
		if cfg.Host == "" {
			cfg.Host = "localhost"
		}
	}
	if cfg.OutputBytes == 0 {
		cfg.OutputBytes = 8192
	}
	cfg.OutputBytes = min(max(512, cfg.OutputBytes), 1<<20)
	cfg.TrustedPath = slices.Clone(cfg.TrustedPath)
	if cfg.SudoArgv == nil {
		cfg.SudoArgv = proc.SudoArgv
	}
	return &packageManageTool{cfg: cfg, resolveSudo: cfg.SudoArgv, euid: os.Geteuid,
		btrfsRoot: packageBtrfsRoot, apply: make(chan struct{}, 1)}
}

var (
	_ Reviewer   = (*packageManageTool)(nil)
	_ Prechecker = (*packageManageTool)(nil)
)

func (*packageManageTool) LocalReadOnly() bool { return false }

func (*packageManageTool) Name() string { return "package_manage" }

func (*packageManageTool) Description() string {
	return "Preview or change system packages with apt, dnf or Homebrew formulae. Plan with package names previews installation. Plan without names shows upgrade candidates or an upgrade transaction. Use all:true for an all-package upgrade."
}

func (*packageManageTool) Schema() json.RawMessage {
	return json.RawMessage(`{"type":"object","additionalProperties":false,"required":["action"],
		"properties":{"action":{"enum":["plan","upgrade","install","remove"]},
		"packages":{"type":"array","maxItems":32,"items":{"type":"string","maxLength":128}},
		"manager":{"enum":["apt","dnf","brew"]},"all":{"type":"boolean"},"snapshot":{"type":"boolean"}}}`)
}

func (t *packageManageTool) refusal(reason string) error {
	return &RefusalError{Tool: t.Name(), Reason: reason, Cause: errPackageRefusal}
}

func (t *packageManageTool) resolve(name string) (string, error) {
	if len(t.cfg.TrustedPath) > 0 {
		for _, dir := range t.cfg.TrustedPath {
			if !filepath.IsAbs(dir) {
				continue
			}
			r, err := proc.Resolve(filepath.Join(dir, name))
			if err == nil {
				return r.Path, nil
			}
			if !errors.Is(err, proc.ErrNotFound) {
				return "", err
			}
		}
		return "", fmt.Errorf("%w: %s", proc.ErrNotFound, name)
	}
	r, err := proc.Resolve(name)
	if err != nil {
		return "", err
	}
	if r.SystemOwned {
		return r.RealPath, nil
	}
	// Homebrew's standard installation is managed by its unprivileged owner.
	if name == "brew" && t.euid() > 0 && (r.Path == "/opt/homebrew/bin/brew" || r.Path == "/usr/local/bin/brew") {
		return r.Path, nil
	}
	return "", fmt.Errorf("package_manage: %s is not system-owned", name)
}

func (t *packageManageTool) operation(raw json.RawMessage) (packageOperation, error) {
	var a packageOperation
	if len(raw) > 32<<10 {
		return a, errors.New("package arguments are too large")
	}
	if err := decodeReadArgs(raw, &a.packageManageArgs); err != nil {
		return a, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return a, err
	}
	for _, field := range fields {
		if bytes.Equal(field, []byte("null")) {
			return a, errors.New("package arguments must not be null")
		}
	}
	switch a.Action {
	case "plan", "upgrade", "install", "remove":
	default:
		return a, errors.New("action must be plan, upgrade, install or remove")
	}
	if len(a.Packages) > packageMaxArgs {
		return a, errors.New("at most 32 package names may be specified")
	}
	if a.All && (len(a.Packages) != 0 || a.Action == "install" || a.Action == "remove") {
		return a, errors.New("all:true is only for plan or upgrade without named packages")
	}
	if len(a.Packages) == 0 && a.Action != "plan" && !a.All {
		return a, errors.New("specify packages or use all:true for upgrade")
	}
	if a.Action == "plan" && a.Snapshot {
		return a, errors.New("snapshot is only available for a mutation")
	}

	var managers []string
	switch t.cfg.GOOS {
	case "linux":
		managers = []string{"apt", "dnf"}
	case "darwin":
		managers = []string{"brew"}
	default:
		return a, t.refusal("unsupported on this OS (" + t.cfg.GOOS + ")")
	}
	if a.Manager != "" {
		if !slices.Contains(managers, a.Manager) {
			return a, fmt.Errorf("package manager %q is unsupported on %s", a.Manager, t.cfg.GOOS)
		}
		managers = []string{a.Manager}
	}
	for _, manager := range managers {
		bin, err := t.resolve(packageBinaryName[manager])
		if err == nil {
			a.Manager, a.binary = manager, bin
			break
		}
		if !errors.Is(err, proc.ErrNotFound) {
			return a, err
		}
	}
	if a.binary == "" {
		return a, errors.New("no supported package manager found in the trusted PATH")
	}

	seen := make(map[string]bool, len(a.Packages))
	for _, name := range a.Packages {
		if !validPackageSpec(a.Manager, name) {
			return a, errors.New("invalid package name or version selector")
		}
		if seen[name] {
			return a, errors.New("duplicate package name or version selector")
		}
		seen[name] = true
	}
	a.verb = a.Action
	if a.Action == "plan" {
		a.verb = "install"
		if len(a.Packages) == 0 {
			a.verb = "upgrade"
		}
	}
	return a, nil
}

func validPackageSpec(manager, name string) bool {
	if len(name) > packageMaxName {
		return false
	}
	lower := strings.ToLower(name)
	for _, ext := range []string{".deb", ".rpm", ".rb"} {
		if strings.HasSuffix(lower, ext) {
			return false
		}
	}
	if manager == "apt" {
		base, _, _ := strings.Cut(name, "=")
		// APT interprets these suffixes as an operation override.
		return aptPackageSpec.MatchString(name) && !strings.HasSuffix(base, "+") && !strings.HasSuffix(base, "-")
	}
	return packageName.MatchString(name)
}

func (a packageOperation) effects() []securitypolicy.Effect {
	setting := securitypolicy.SettingPackageChanges
	if a.Action == "plan" {
		setting = securitypolicy.SettingReadCommands
	}
	targets := a.Packages
	if len(targets) == 0 {
		targets = []string{"all upgradable"}
	}
	effects := make([]securitypolicy.Effect, 0, len(targets)+1)
	for _, target := range targets {
		effects = append(effects, securitypolicy.Effect{Setting: setting, Target: a.Manager + "/" + target, Detail: a.Action + " with " + a.Manager})
	}
	if a.Action != "plan" && a.Manager != "brew" {
		effects = append(effects, securitypolicy.Effect{Setting: securitypolicy.SettingPrivilegeEscalation,
			Detail: "run the system package transaction with administrative privileges"})
	}
	return effects
}

func (t *packageManageTool) Effects(raw json.RawMessage) ([]securitypolicy.Effect, error) {
	a, err := t.operation(raw)
	if err != nil {
		return nil, err
	}
	return a.effects(), nil
}

func (t *packageManageTool) Precheck(raw json.RawMessage) error {
	a, err := t.operation(raw)
	if err != nil {
		return err
	}
	_, err = t.precheck(context.Background(), a)
	return err
}

func (t *packageManageTool) precheck(ctx context.Context, a packageOperation) (map[string]bool, error) {
	if a.Manager == "brew" && t.euid() <= 0 {
		return nil, t.refusal("Homebrew requires an unprivileged user")
	}
	if a.Action == "remove" {
		for _, spec := range a.Packages {
			name, _, _ := strings.Cut(spec, "=")
			if a.Manager == "dnf" {
				name = dnfVersionedName.Split(name, 2)[0]
				name, _, _ = strings.Cut(name, ".")
			}
			if protectedPackage(name) || packageRunningKernel(a.Manager, name, "", "") {
				return nil, t.refusal("cannot remove protected package " + name)
			}
		}
	}
	if a.Snapshot && (t.cfg.Snapshotter == nil || t.cfg.GOOS != "linux" || !t.btrfsRoot()) {
		return nil, errors.New("snapshot unavailable: a Btrfs root and a configured snapshot backend are required")
	}
	if a.Manager == "apt" && a.Action == "remove" {
		essential, err := t.aptEssentials(ctx)
		if err != nil {
			return nil, err
		}
		for _, spec := range a.Packages {
			name, _, _ := strings.Cut(spec, "=")
			name, _, _ = strings.Cut(name, ":")
			if essential[name] {
				return nil, t.refusal("cannot remove essential package " + name)
			}
		}
		return essential, nil
	}
	return nil, nil
}

func protectedPackage(name string) bool {
	name = strings.ToLower(name)
	name, _, _ = strings.Cut(name, ":")
	for _, base := range []string{"apt", "apt-get", "dpkg", "dnf", "dnf5", "yum", "rpm", "brew", "homebrew",
		"sudo", "openssh-server", "systemd", "libc6", "glibc"} {
		if name == base || strings.HasPrefix(name, base+"-") {
			return true
		}
	}
	return false
}

// Match the running release rather than blocking the RPM manager's normal
// pruning of older install-only kernels during upgrades. An unversioned
// RPM selector, or missing running release information, is ambiguous.
func packageRunningKernel(manager, name, version, arch string) bool {
	name, _, _ = strings.Cut(name, ":")
	apt := manager == "apt" && (strings.HasPrefix(name, "linux-image-") || strings.HasPrefix(name, "linux-modules-"))
	dnf := manager == "dnf" && (name == "kernel" || strings.HasPrefix(name, "kernel-"))
	if !apt && !dnf {
		return false
	}
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	release := strings.TrimSpace(string(b))
	if err != nil || release == "" || (dnf && version == "") {
		return true
	}
	if apt {
		return strings.HasSuffix(name, "-"+release)
	}
	if _, evr, ok := strings.Cut(version, ":"); ok {
		version = evr
	}
	return release == version+"."+arch || release == version
}

func (t *packageManageTool) checkRemovals(ctx context.Context, a packageOperation, m packageManifest, essential map[string]bool) error {
	if m.essentialRemoval {
		return t.refusal("APT marked this transaction as removing essential packages")
	}
	for _, p := range m.Packages {
		if p.Action != "remove" {
			continue
		}
		if protectedPackage(p.Name) || packageRunningKernel(a.Manager, p.Name, p.Before, p.Arch) {
			return t.refusal("transaction would remove protected package " + p.Name)
		}
		if a.Manager == "apt" {
			if essential == nil {
				var err error
				essential, err = t.aptEssentials(ctx)
				if err != nil {
					return err
				}
			}
			name, _, _ := strings.Cut(p.Name, ":")
			if essential[name] {
				return t.refusal("transaction would remove essential package " + p.Name)
			}
		}
	}
	return nil
}

func (t *packageManageTool) aptEssentials(ctx context.Context) (map[string]bool, error) {
	bin, err := t.resolve("dpkg-query")
	if err != nil {
		return nil, fmt.Errorf("cannot verify essential APT packages: %w", err)
	}
	r, err := t.command(ctx, []string{bin, "-W", "-f=${Package}\t${Essential}\n"}, time.Minute, packagePlanCap)
	if err != nil {
		return nil, err
	}
	out, ok := packageOutput(r)
	if !ok || r.ExitCode() != 0 {
		return nil, errors.New("cannot verify essential APT packages")
	}
	essential := make(map[string]bool)
	for _, line := range strings.Split(out, "\n") {
		if line == "" {
			continue
		}
		name, flag, ok := strings.Cut(line, "\t")
		if !ok || !packageName.MatchString(name) || (flag != "" && flag != "no" && flag != "yes") {
			return nil, errors.New("cannot parse essential APT packages")
		}
		if flag == "yes" {
			essential[name] = true
		}
	}
	return essential, nil
}

func packageBtrfsRoot() bool {
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	var root string
	for _, line := range strings.Split(string(data), "\n") {
		before, after, ok := strings.Cut(line, " - ")
		fields, fs := strings.Fields(before), strings.Fields(after)
		if ok && len(fields) >= 5 && fields[4] == "/" && len(fs) > 0 {
			root = fs[0]
		}
	}
	return root == "btrfs"
}

var packageEnv = [][2]string{
	{"LC_ALL", "C"}, {"LANG", "C"}, {"TERM", "dumb"}, {"NO_COLOR", "1"}, {"DEBIAN_FRONTEND", "noninteractive"}, {"NEEDRESTART_MODE", "l"},
	{"NONINTERACTIVE", "1"}, {"HOMEBREW_NO_AUTO_UPDATE", "1"}, {"HOMEBREW_NO_INSTALL_CLEANUP", "1"}, {"HOMEBREW_NO_AUTOREMOVE", "1"},
	{"HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK", "1"}, {"HOMEBREW_NO_ASK", "1"}, {"HOMEBREW_NO_ANALYTICS", "1"}, {"HOMEBREW_NO_ENV_HINTS", "1"},
}

func (t *packageManageTool) command(ctx context.Context, argv []string, timeout time.Duration, cap int) (*proc.Result, error) {
	r, err := fixedRun{path: t.cfg.TrustedPath, vars: packageEnv, timeout: timeout, stdoutCap: cap, stderrCap: cap}.run(ctx, argv...)
	if err != nil {
		return nil, err
	}
	stage := r.Stages[0]
	switch {
	case r.Canceled:
		err = ctx.Err()
	case r.TimedOut:
		err = fmt.Errorf("%s timed out after %s", filepath.Base(argv[0]), timeout)
	default:
		err = errors.Join(stage.Err, stage.Cleanup)
	}
	return r, err
}

func (a packageOperation) argv(dry bool) []string { return a.argvFor(dry, a.Packages) }

// argvFor is the dry-run or apply argv with pkgs as the package arguments.
func (a packageOperation) argvFor(dry bool, pkgs []string) []string {
	argv := []string{a.binary}
	switch a.Manager {
	case "apt":
		verb := a.verb
		if dry {
			argv = append(argv, "-s")
		} else {
			// sudo drops the environment, so non-interactive behaviour is
			// passed as options. DEBIAN_FRONTEND and NEEDRESTART_MODE are set
			// in the child environment; under sudo they reach apt only with
			// a sudoers env_keep (see PackageManageConfig).
			argv = append(argv, "-y", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold",
				"-o", "DPkg::Lock::Timeout=120")
		}
		argv = append(argv, "-o", "APT::Get::allow-remove-essential=false")
		if verb == "upgrade" && len(a.Packages) > 0 {
			verb = "install"
			argv = append(argv, "--only-upgrade")
		} else if verb == "upgrade" {
			verb = "dist-upgrade"
		}
		argv = append(argv, verb)
	case "dnf":
		argv = append(argv, "--color=never")
		if dry {
			argv = append(argv, "--cacheonly")
		} else {
			// Keep the cached solver inputs while allowing the RPM payloads
			// to download. DNF4's --cacheonly also blocks RPM downloads.
			argv = append(argv, "--setopt=metadata_expire=-1", "--setopt=*.metadata_expire=-1",
				"--setopt=check_config_file_age=False")
		}
		switch {
		case dry && a.Action == "plan" && a.verb == "upgrade":
			argv = append(argv, "check-update")
		case dry:
			argv = append(argv, "--assumeno", a.verb)
		default:
			argv = append(argv, "-y", a.verb)
		}
	case "brew":
		if dry && a.Action == "plan" && a.verb == "upgrade" {
			return append(argv, "outdated", "--json=v2", "--formula")
		}
		verb := a.verb
		if verb == "remove" {
			verb = "uninstall"
		}
		argv = append(argv, verb, "--formula")
		if dry {
			argv = append(argv, "--dry-run")
		}
	}
	return append(argv, pkgs...)
}

// exactSpecs pins the requested packages to the versions the reviewed
// manifest resolved them to, so the transaction cannot pick another
// version than the operator approved: apt name=version; dnf the exact
// NEVRA (for an all-package upgrade, every reviewed upgrade). A request the
// manifest does not resolve (nothing to do) and brew are left as given.
func (a packageOperation) exactSpecs(m packageManifest) []string {
	switch {
	case a.Manager == "dnf" && a.All:
		var specs []string
		for _, p := range m.Packages {
			if p.Action == "upgrade" {
				specs = append(specs, dnfNEVRA(p.Name, p.After, p.Arch))
			}
		}
		return specs
	case a.Manager != "apt" && a.Manager != "dnf":
		return a.Packages
	}
	var specs []string
	for _, spec := range a.Packages {
		name, _, _ := strings.Cut(spec, "=")
		var pinned []string
		for _, p := range m.Packages {
			switch {
			case p.Name != name:
			case a.Manager == "apt" && (p.Action == "install" || p.Action == "upgrade") && a.Action != "remove":
				pinned = append(pinned, name+"="+p.After)
			case a.Manager == "dnf" && p.Action == "remove" && a.Action == "remove":
				pinned = append(pinned, dnfNEVRA(p.Name, p.Before, p.Arch))
			case a.Manager == "dnf" && p.Action != "remove" && a.Action != "remove":
				pinned = append(pinned, dnfNEVRA(p.Name, p.After, p.Arch))
			}
		}
		if len(pinned) == 0 {
			pinned = []string{spec}
		}
		specs = append(specs, pinned...)
	}
	return specs
}

func dnfNEVRA(name, evr, arch string) string { return name + "-" + evr + "." + arch }

// applyArgv is the exact transaction: one of two fixed shapes, `sudo -n --
// systemd-inhibit ... -- <manager> ...` or `sudo -n -- <manager> ...`
// (without sudo when already root, and without systemd-inhibit where it is
// missing, which inhibited reports). No env or other launcher is nested.
func (t *packageManageTool) applyArgv(a packageOperation, m packageManifest) (argv []string, inhibited bool, err error) {
	argv = a.argvFor(false, a.exactSpecs(m))
	if a.Manager == "brew" {
		return argv, false, nil
	}
	switch inhibit, err := t.resolve("systemd-inhibit"); {
	case err == nil:
		argv, inhibited = append([]string{inhibit, "--what=shutdown:sleep:idle", "--mode=block", "--who=cvkeharness",
			"--why=Applying package changes", "--"}, argv...), true
	case !errors.Is(err, proc.ErrNotFound):
		return nil, false, err
	}
	if t.euid() != 0 {
		argv, err = t.resolveSudo(proc.TierB, append([]string{"sudo", "-n", "--"}, argv...))
	}
	return argv, inhibited, err
}

const packageNoInhibit = "systemd-inhibit is not available: shutdown and sleep are not blocked during the transaction."

var errPackageExpired = errors.New("package review expired before the change started; nothing was changed; review it again")

var errPackageUnreviewed = errors.New("package_manage refused: no current review of these exact arguments; nothing was changed")

func packageDigest(m packageManifest, argv []string) [sha256.Size]byte {
	b, _ := json.Marshal(struct {
		Manifest packageManifest
		Argv     []string
	}{m, argv})
	return sha256.Sum256(b)
}

func (t *packageManageTool) Review(ctx context.Context, raw json.RawMessage) (approval.EffectCard, error) {
	a, err := t.operation(raw)
	if err != nil {
		return approval.EffectCard{}, err
	}
	essential, err := t.precheck(ctx, a)
	if err != nil {
		return approval.EffectCard{}, err
	}
	m, err := t.manifest(ctx, a)
	if err != nil {
		return approval.EffectCard{}, err
	}

	dry := a.Action == "plan"
	argv, inhibited := a.argv(true), true
	if !dry {
		if err := t.checkRemovals(ctx, a, m, essential); err != nil {
			return approval.EffectCard{}, err
		}
		argv, inhibited, err = t.applyArgv(a, m)
		if err != nil {
			return approval.EffectCard{}, err
		}
	}
	digest := packageDigest(m, argv)
	if !dry {
		t.recordReview(raw, digest, time.Now().Add(packageReviewTTL))
	}

	verb := map[string]string{"plan": "Preview", "upgrade": "Upgrade", "install": "Install", "remove": "Remove"}[a.Action]
	noun := "packages"
	if len(m.Packages) == 1 {
		noun = "package"
	}
	reversibility := approval.ReversibilityUnknown
	summary := fmt.Sprintf("%s %d %s with %s (%d install, %d upgrade, %d remove).",
		verb, len(m.Packages), noun, a.Manager, m.Counts.Install, m.Counts.Upgrade, m.Counts.Remove)
	switch {
	case dry:
		reversibility = approval.Reversible
		if m.Candidates {
			summary += " Upgrade candidates only."
		}
	case a.Snapshot:
		reversibility = approval.Recoverable
		summary += " A Btrfs root snapshot will be taken before applying."
	default:
		summary += " Package changes are not automatically reversible."
	}
	if m.Download != "" {
		summary += " Download " + m.Download + "."
	}
	if packageRestartWarning(m) {
		summary += " Expect a reboot or service restarts after core package updates."
	}
	if !inhibited && a.Manager != "brew" {
		summary += " " + packageNoInhibit
	}
	card := approval.EffectCard{
		Action: t.Name(), Summary: summary, Command: secrets.Mask(packageDisplayArgv(argv)),
		DryRun: dry, Target: approval.Target{Host: t.cfg.Host}, Effects: a.effects(),
		Reversibility: reversibility, SalientTarget: t.cfg.Host,
	}
	for _, p := range m.Packages {
		subject := a.Manager + "/" + p.Name
		if p.Arch != "" {
			subject += ":" + p.Arch
		}
		card.Changes = append(card.Changes, approval.Change{
			Kind: approval.ChangePackage, Subject: subject, Action: p.Action,
			Before: secrets.Mask(absentVersion(p.Before)), After: secrets.Mask(absentVersion(p.After)),
		})
	}
	if !dry {
		card.PlanDigest = fmt.Sprintf("%x", digest)
		card.Undo = "Remove newly installed packages, reinstall prior versions from a trusted archive, and restore configuration or data from backup."
		if a.Snapshot {
			card.Undo = "Use the returned pre-change Btrfs snapshot path for operator-led root restoration."
		} else if t.cfg.Snapshotter == nil || !t.btrfsRoot() {
			card.Undo = "Snapshot unavailable. " + card.Undo
		}
	}
	card.SalientTarget = approval.SalientTarget(card)
	card.Tier = approval.MinimumTier(card)
	return card, nil
}

func absentVersion(version string) string {
	if version == "" {
		return "absent"
	}
	return version
}

func packageDisplayArgv(argv []string) string {
	args := slices.Clone(argv)
	for i, arg := range args {
		if strings.ContainsAny(arg, " \t\n\"\\") {
			args[i] = strconv.Quote(arg)
		}
	}
	return strings.Join(args, " ")
}

func packageRestartWarning(m packageManifest) bool {
	for _, p := range m.Packages {
		if p.Action == "remove" {
			continue
		}
		for _, prefix := range []string{"kernel", "linux-image", "libc6", "glibc", "systemd", "openssl", "libssl"} {
			if strings.HasPrefix(p.Name, prefix) {
				return true
			}
		}
	}
	return false
}

// result builds the model-facing result. Only the package manager's own
// transaction output is third-party text (maintainer scripts, repository
// messages) and taints it; the plan manifest is the tool's structured,
// field-validated summary.
func (t *packageManageTool) result(manager, header, body string, truncated bool) Result {
	res := finish(termui.Sanitize(header), termui.Sanitize(body), truncated, false, t.cfg.OutputBytes)
	return res
}

func (t *packageManageTool) transcript(manager, header, body string, truncated bool) Result {
	if body = strings.TrimSpace(body); body != "" {
		body = untrustedHeader(manager) + body + untrustedFooter + "\n"
	}
	res := t.result(manager, header, body, truncated)
	if body != "" {
		res.Taint = t.Name() + ":" + manager
	}
	return res
}

func (t *packageManageTool) Run(ctx context.Context, raw json.RawMessage) (Result, error) {
	a, err := t.operation(raw)
	if err != nil {
		return Result{}, err
	}
	if a.Action == "plan" {
		if _, err := t.precheck(ctx, a); err != nil {
			return Result{}, err
		}
		m, err := t.manifest(ctx, a)
		if err != nil {
			return Result{}, err
		}
		data, _ := json.Marshal(m)
		return t.result(a.Manager, "", string(data), false), nil
	}

	review, ok := t.takeReview(ctx, raw)
	if !ok {
		return Result{}, errPackageUnreviewed
	}
	select {
	case t.apply <- struct{}{}:
		defer func() { <-t.apply }()
	case <-ctx.Done():
		return Result{}, ctx.Err()
	}
	if !review.live() {
		return Result{}, errPackageExpired
	}
	essential, err := t.precheck(ctx, a)
	if err != nil {
		return Result{}, err
	}
	var argv []string
	inhibited := true
	verify := func() (packageManifest, error) {
		m, err := t.manifest(ctx, a)
		if err != nil {
			return m, err
		}
		if err := t.checkRemovals(ctx, a, m, essential); err != nil {
			return m, err
		}
		if argv, inhibited, err = t.applyArgv(a, m); err != nil {
			return m, err
		}
		if packageDigest(m, argv) != review.digest {
			return m, errPackageDrift
		}
		return m, nil
	}
	m, err := verify()
	if err != nil {
		return Result{}, err
	}
	if len(m.Packages) == 0 {
		return t.result(a.Manager, "", "No package changes to apply.", false), nil
	}
	header := ""
	if !review.live() {
		return Result{}, errPackageExpired
	}
	if a.Snapshot {
		id, err := t.cfg.Snapshotter.Snapshot(ctx, "cvkeharness-package-"+a.Action)
		if err != nil {
			return Result{}, fmt.Errorf("pre-change snapshot failed: %s", clipHead(secrets.Mask(termui.SanitizeLine(err.Error())), 512))
		}
		if strings.TrimSpace(id) == "" {
			return Result{}, errors.New("snapshot backend returned no recovery ID")
		}
		header = "Pre-change snapshot " + termui.SanitizeLine(id) + "\n"
		if _, err := verify(); err != nil {
			return t.result(a.Manager, header, "", false), err
		}
	}
	if !review.live() && !a.Snapshot {
		return t.result(a.Manager, header, "", false), errPackageExpired
	}
	if !inhibited && a.Manager != "brew" {
		header += packageNoInhibit + "\n"
	}
	r, err := t.command(ctx, argv, 20*time.Minute, t.cfg.OutputBytes+maskSlack)
	if r == nil {
		res := t.result(a.Manager, header, "", false)
		res.Failed, res.FailDetail = true, "could not start the package transaction"
		return res, err
	}
	detail := ""
	switch {
	case err != nil:
		detail = clipHead(secrets.Mask(termui.SanitizeLine(err.Error())), 120)
	case r.ExitCode() != 0:
		detail = fmt.Sprintf("exit status %d", r.ExitCode())
		err = fmt.Errorf("%s exited with status %d; package state may have changed", a.Manager, r.ExitCode())
	default:
		if diff := t.verifyApplied(ctx, a, m); diff != "" {
			detail = clipHead(diff, 160)
			header += "NOT AS REVIEWED: " + diff + "\n"
		} else {
			header += "Verified: the installed versions match the reviewed plan.\n"
		}
		header += t.restartReport(ctx, a) + "\n\n"
	}
	body := string(r.Stdout) + string(r.Stderr)
	res := t.transcript(a.Manager, header, body, r.StdoutTruncated || r.StderrTruncated)
	res.Failed, res.FailDetail = detail != "", detail
	return res, err
}

func (t *packageManageTool) verifyApplied(ctx context.Context, a packageOperation, m packageManifest) string {
	var installed map[string][]string
	var err error
	if a.Manager == "brew" {
		installed, err = t.brewInstalledVersions(ctx, a.binary)
	} else {
		installed, err = t.installedVersions(ctx, a.Manager, m)
	}
	if err != nil {
		return "could not verify the installed versions: " + err.Error()
	}
	var diffs []string
	for _, p := range m.Packages {
		key, want := p.Name, p.After
		if a.Manager == "dnf" {
			key += "." + p.Arch
		} else if a.Manager == "brew" {
			key = filepath.Base(p.Name)
		}
		have := installed[key]
		switch {
		case p.Action == "remove" && a.Manager == "dnf" && slices.Contains(have, trimEpoch0(p.Before)):
			diffs = append(diffs, fmt.Sprintf("%s %s is still installed", p.Name, p.Before))
		case p.Action == "remove" && a.Manager != "dnf" && len(have) > 0:
			diffs = append(diffs, fmt.Sprintf("%s is still installed (%s)", p.Name, strings.Join(have, ", ")))
		case p.Action != "remove" && !slices.Contains(have, trimEpoch0(want)):
			diffs = append(diffs, fmt.Sprintf("%s is %s, reviewed %s", p.Name, cmp.Or(strings.Join(have, ", "), "not installed"), want))
		}
	}
	if len(diffs) == 0 {
		return ""
	}
	slices.Sort(diffs)
	return "the applied transaction differs from the reviewed plan: " + strings.Join(diffs[:min(len(diffs), 8)], "; ")
}

func (t *packageManageTool) brewInstalledVersions(ctx context.Context, binary string) (map[string][]string, error) {
	r, err := t.command(ctx, []string{binary, "list", "--versions", "--formula"}, time.Minute, packagePlanCap)
	if err != nil {
		return nil, err
	}
	text, ok := packageOutput(r)
	if !ok || r.ExitCode() != 0 {
		return nil, errors.New("the Homebrew formula version query failed")
	}
	out := make(map[string][]string)
	for line := range strings.Lines(text) {
		fields := strings.Fields(line)
		if len(fields) < 2 || !brewPackageName.MatchString(fields[0]) || !allPackageNames(fields[1:], packageVersion) {
			return nil, errors.New("the Homebrew formula version query returned an invalid record")
		}
		key := filepath.Base(fields[0])
		if _, exists := out[key]; exists {
			return nil, errors.New("the Homebrew formula version query returned duplicate formula records")
		}
		out[key] = fields[1:]
	}
	return out, nil
}

func trimEpoch0(v string) string { return strings.TrimPrefix(v, "0:") }

// installedVersions reads the package database: apt keys are names (with
// :arch when the manifest qualifies them), dnf keys name.arch; versions
// have a zero epoch removed.
func (t *packageManageTool) installedVersions(ctx context.Context, manager string, m packageManifest) (map[string][]string, error) {
	out := map[string][]string{}
	var argv []string
	if manager == "apt" {
		bin, err := t.resolve("dpkg-query")
		if err != nil {
			return nil, err
		}
		argv = []string{bin, "-W", "-f=${Package}\t${Architecture}\t${Version}\t${db:Status-Abbrev}\n", "--"}
		for _, p := range m.Packages {
			argv = append(argv, p.Name)
		}
	} else {
		bin, err := t.resolve("rpm")
		if err != nil {
			return nil, err
		}
		argv = []string{bin, "-qa", "--qf", "%{NAME}\t%{ARCH}\t%{EVR}\tii \n"}
	}
	r, err := t.command(ctx, argv, time.Minute, packagePlanCap)
	if err != nil {
		return nil, err
	}
	text, ok := packageOutput(r)
	// dpkg-query exits 1 when a removed package is no longer known.
	if !ok || (r.ExitCode() != 0 && !(manager == "apt" && r.ExitCode() == 1)) {
		return nil, errors.New("the package database query failed")
	}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 4 || !strings.HasPrefix(f[3], "ii") {
			continue
		}
		key := f[0]
		if manager == "dnf" {
			key += "." + f[1]
		}
		out[key] = append(out[key], trimEpoch0(f[2]))
		out[f[0]+":"+f[1]] = append(out[f[0]+":"+f[1]], trimEpoch0(f[2]))
	}
	return out, nil
}

func packageOutput(r *proc.Result) (string, bool) {
	if r.StdoutTruncated || r.StderrTruncated {
		return "", false
	}
	out := string(r.Stdout)
	// A line-oriented record must be newline terminated. Structured JSON
	// is self-delimiting and checked independently.
	return out, (out == "" || strings.HasSuffix(out, "\n")) &&
		(len(r.Stderr) == 0 || r.Stderr[len(r.Stderr)-1] == '\n')
}

func (t *packageManageTool) manifest(ctx context.Context, a packageOperation) (packageManifest, error) {
	argv := a.argv(true)
	r, err := t.command(ctx, argv, time.Minute, packagePlanCap)
	if err != nil {
		return packageManifest{}, err
	}
	out, ok := packageOutput(r)
	if !ok {
		return packageManifest{}, errPackageParse
	}
	m := packageManifest{Manager: a.Manager, Verb: a.verb, Packages: []packageChange{}}
	stderr := strings.TrimSpace(string(r.Stderr))
	switch a.Manager {
	case "apt":
		if r.ExitCode() != 0 || stderr != "" {
			return m, packageRefused("apt-get", stderr)
		}
		if err = parseAptManifest(out, &m); err != nil && strings.Contains(out, "The following held packages will be changed:") {
			return m, errors.New("apt-get refused the dry run; nothing was changed: the transaction would change held packages " +
				"(apt-mark showhold lists them); release them in an operator session first")
		}
	case "dnf":
		m.Candidates = a.Action == "plan" && a.verb == "upgrade"
		if m.Candidates {
			if !dnfRepositoryMessages(stderr) {
				return m, errPackageParse
			}
			err = parseDnfCandidates(out, r.ExitCode(), &m)
		} else if err = parseDnfManifest(out, stderr, r.ExitCode(), &m); err != nil {
			err = packageRefused("dnf", stderr)
		}
		if err == nil {
			err = t.dnfBeforeVersions(ctx, &m)
		}
	case "brew":
		if r.ExitCode() != 0 {
			return m, errPackageParse
		}
		m.Candidates = a.Action == "plan" && a.verb == "upgrade"
		if m.Candidates {
			if stderr != "" {
				return m, errPackageParse
			}
			err = parseBrewOutdated(out, &m)
		} else {
			err = parseBrewManifest(out, stderr, &m)
		}
	}
	if err != nil {
		return m, err
	}
	// A manifest that means the same thing hashes the same even if the
	// manager changes the order in which it prints independent packages.
	slices.SortFunc(m.Packages, func(a, b packageChange) int {
		return strings.Compare(a.Name+" "+a.Arch+" "+a.Action+" "+a.Before+" "+a.After,
			b.Name+" "+b.Arch+" "+b.Action+" "+b.Before+" "+b.After)
	})
	return m, nil
}

var packageReasonLine = regexp.MustCompile(`^(?:E: |Error: |No match for argument|Unable to find a match|Problem: )`)

// packageRefused explains a failed dry run with the manager's own error
// lines (at most three, sanitized, masked and clipped), or, without any,
// errPackageParse.
func packageRefused(manager, stderr string) error {
	var reasons []string
	for _, line := range strings.Split(stderr, "\n") {
		line = strings.TrimSpace(termui.SanitizeLine(line))
		if packageReasonLine.MatchString(line) && len(reasons) < 3 {
			reasons = append(reasons, clipHead(secrets.Mask(line), 200))
		}
	}
	if len(reasons) == 0 {
		return errPackageParse
	}
	return fmt.Errorf("%s refused the dry run; nothing was changed: %s", manager, strings.Join(reasons, " / "))
}

func (m *packageManifest) add(p packageChange) {
	m.Packages = append(m.Packages, p)
	switch p.Action {
	case "install":
		m.Counts.Install++
	case "upgrade":
		m.Counts.Upgrade++
	case "remove":
		m.Counts.Remove++
	}
}

var (
	aptSummary = regexp.MustCompile(`^(\d+) upgraded, (\d+) newly installed, (\d+) to remove and (\d+) not upgraded\.$`)
	aptInstall = regexp.MustCompile(`^Inst (\S+)(?: \[([^\]\s]+)\])? \((\S+)(?: ([^()]+))?\)(?: \[[a-zA-Z0-9:.+_ -]*\])*$`)
	aptConf    = regexp.MustCompile(`^Conf (\S+) \((\S+)(?: [^()]+)?\)(?: \[[a-zA-Z0-9:.+_ -]*\])*$`)
	aptRemove  = regexp.MustCompile(`^Remv (\S+) \[([^\]\s]+)\](?: \[[a-zA-Z0-9:.+_ -]*\])*$`)
	aptOrigin  = regexp.MustCompile(`^([a-zA-Z0-9 ./_,:+~=-]*?)(?: ?\[([a-zA-Z0-9_-]+)\])?$`)
	aptSize    = regexp.MustCompile(`^Need to get ((?:` + packageSize + `/)?` + packageSize + `) of archives\.$`)
)

func parseAptManifest(out string, m *packageManifest) error {
	var expected *packageCounts
	pending := make(map[string]string)
	seen := make(map[string]bool)
	inList := false
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		switch {
		case expected == nil:
			switch line {
			case "NOTE: This is only a simulation!", "apt-get needs root privileges for real execution.",
				"Keep also in mind that locking is deactivated,", "so don't depend on the relevance to the real current situation!",
				"Reading package lists...", "Building dependency tree...", "Reading state information...", "Calculating upgrade...",
				"The following packages were automatically installed and are no longer required:",
				"The following additional packages will be installed:", "Suggested packages:", "Recommended packages:",
				"The following packages have been kept back:", "The following upgrades have been deferred due to phasing:",
				"The following packages have been held back:", "The following packages will be upgraded:",
				"The following NEW packages will be installed:", "The following packages will be REMOVED:":
				inList = strings.HasSuffix(line, ":")
				continue
			case "WARNING: The following essential packages will be removed.":
				m.essentialRemoval = true
				continue
			case "This should NOT be done unless you know exactly what you are doing!":
				inList = m.essentialRemoval
				continue
			case "Use 'apt autoremove' to remove them.", "Use 'apt-get autoremove' to remove them.":
				inList = false
				continue
			}
			if f := aptSummary.FindStringSubmatch(line); f != nil {
				counts, ok := packageNumbers(f[1:])
				if !ok {
					return errPackageParse
				}
				expected = &packageCounts{Upgrade: counts[0], Install: counts[1], Remove: counts[2], NotUpgraded: counts[3]}
				continue
			}
			if inList && strings.HasPrefix(raw, " ") && allPackageNames(strings.Fields(line), aptPackageName) {
				continue
			}
		case strings.HasPrefix(line, "Inst "):
			f := aptInstall.FindStringSubmatch(line)
			if f == nil || !aptPackageName.MatchString(f[1]) || seen[f[1]] || !packageVersion.MatchString(f[3]) ||
				(f[2] != "" && !packageVersion.MatchString(f[2])) {
				return errPackageParse
			}
			origin := aptOrigin.FindStringSubmatch(f[4])
			if origin == nil {
				return errPackageParse
			}
			action := "install"
			if f[2] != "" {
				action = "upgrade"
			}
			m.add(packageChange{Name: f[1], Action: action, Before: f[2], After: f[3], Origin: strings.TrimSpace(origin[1])})
			seen[f[1]], pending[f[1]] = true, f[3]
			continue
		case strings.HasPrefix(line, "Conf "):
			f := aptConf.FindStringSubmatch(line)
			if f == nil || pending[f[1]] == "" || pending[f[1]] != f[2] {
				return errPackageParse
			}
			delete(pending, f[1])
			continue
		case strings.HasPrefix(line, "Remv "):
			f := aptRemove.FindStringSubmatch(line)
			if f == nil || !aptPackageName.MatchString(f[1]) || seen[f[1]] || !packageVersion.MatchString(f[2]) {
				return errPackageParse
			}
			m.add(packageChange{Name: f[1], Action: "remove", Before: f[2]})
			seen[f[1]] = true
			continue
		default:
			if f := aptSize.FindStringSubmatch(line); f != nil && m.Download == "" && len(seen) == 0 {
				m.Download = f[1]
				continue
			}
		}
		return errPackageParse
	}
	if expected == nil || len(pending) != 0 {
		return errPackageParse
	}
	m.Counts.NotUpgraded = expected.NotUpgraded
	if m.Counts != *expected || (m.essentialRemoval && m.Counts.Remove == 0) {
		return errPackageParse
	}
	return nil
}

func packageNumbers(fields []string) ([]int, bool) {
	nums := make([]int, len(fields))
	for i, field := range fields {
		var err error
		nums[i], err = strconv.Atoi(field)
		if err != nil || nums[i] < 0 {
			return nil, false
		}
	}
	return nums, true
}

func allPackageNames(fields []string, pattern *regexp.Regexp) bool {
	for _, name := range fields {
		if !pattern.MatchString(name) {
			return false
		}
	}
	return true
}

var (
	dnfRepoMessage = regexp.MustCompile(`^[a-zA-Z0-9 ._:/()@+-]+$`)
	dnfInstalled   = regexp.MustCompile(`^Package [a-zA-Z0-9._+:~-]+ is already installed\.$`)
	dnfRepo        = regexp.MustCompile(`^@?[a-zA-Z0-9][a-zA-Z0-9_.:+/-]*$`)
	dnfTimestamp   = regexp.MustCompile(`^Last metadata expiration check: [[:print:]]+\.$`)
	dnfDivider     = regexp.MustCompile(`^={8,}$`)
	dnfSize        = regexp.MustCompile(`^(?:Total download size|Total size): (` + packageSize + `)$`)
	dnf5Size       = regexp.MustCompile(`^Total size of inbound packages is ` + packageSize + `\. Need to download (` + packageSize + `)\.$`)
	dnfRowSize     = regexp.MustCompile(`^` + packageSize + `$`)
	dnfCount       = regexp.MustCompile(`^(Install|Upgrade|Remove|Installing:|Upgrading:|Removing:|Replacing:)\s+(\d+)\s+[pP]ackages?$`)
)

func dnfRepositoryMessages(out string) bool {
	inRepos := false
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case line == "":
		case line == "Updating and loading repositories:":
			inRepos = true
		case line == "Repositories loaded.":
			inRepos = false
		case inRepos && len(line) < 256 && dnfRepoMessage.MatchString(line):
		default:
			return false
		}
	}
	return !inRepos
}

func parseDnfCandidates(out string, code int, m *packageManifest) error {
	if code != 0 && code != 100 {
		return errPackageParse
	}
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || line == "Upgrades" || dnfTimestamp.MatchString(line) {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 3 {
			return errPackageParse
		}
		i := strings.LastIndexByte(f[0], '.')
		if i < 1 || !packageName.MatchString(f[0][:i]) || !packageName.MatchString(f[0][i+1:]) ||
			!packageVersion.MatchString(f[1]) || !dnfRepo.MatchString(f[2]) {
			return errPackageParse
		}
		m.add(packageChange{Name: f[0][:i], Arch: f[0][i+1:], Action: "upgrade", After: f[1], Origin: f[2]})
	}
	if (code == 100) != (len(m.Packages) != 0) {
		return errPackageParse
	}
	return nil
}

func parseDnfManifest(out, stderr string, code int, m *packageManifest) error {
	action := ""
	var expected, rows packageCounts
	var pending []string
	header, summary, abort, nothing := false, false, false, false
	replaced, expectedReplaced := 0, 0
	var stderrLines []string
	for _, line := range strings.Split(stderr, "\n") {
		switch strings.TrimSpace(line) {
		case "Operation aborted.", "Error: Operation aborted.", "Operation aborted by the user.", "AbortedByUserError: Operation aborted by the user.":
			abort = true
		default:
			stderrLines = append(stderrLines, line)
		}
	}
	if !dnfRepositoryMessages(strings.Join(stderrLines, "\n")) {
		return errPackageParse
	}

	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(pending) == 4 {
			if !dnfRowSize.MatchString(line) || !addDnfRow(m, action, pending, line) {
				return errPackageParse
			}
			pending = nil
			if action == "replace" {
				replaced++
			} else {
				incrementDnfCount(&rows, action)
			}
			continue
		}
		switch {
		case !header && (dnfTimestamp.MatchString(line) || line == "Dependencies resolved." ||
			line == "Complete!" || dnfInstalled.MatchString(line)):
			continue
		case !header && (line == "Nothing to do." || line == "Nothing to do"):
			nothing = true
			continue
		case strings.Join(fields, " ") == "Package Arch Version Repository Size":
			if header || nothing {
				return errPackageParse
			}
			header = true
			continue
		case dnfDivider.MatchString(line):
			continue
		case header && (line == "Transaction Summary" || line == "Transaction Summary:"):
			if summary {
				return errPackageParse
			}
			summary = true
			continue
		case summary:
			if f := dnfCount.FindStringSubmatch(line); f != nil {
				n, err := strconv.Atoi(f[2])
				if err != nil {
					return errPackageParse
				}
				switch f[1] {
				case "Install", "Installing:":
					expected.Install = n
				case "Upgrade", "Upgrading:":
					expected.Upgrade = n
				case "Remove", "Removing:":
					expected.Remove = n
				case "Replacing:":
					expectedReplaced = n
				}
				continue
			}
			if f := dnfSize.FindStringSubmatch(line); f != nil {
				m.Download = f[1]
				continue
			}
			if f := dnf5Size.FindStringSubmatch(line); f != nil {
				m.Download = f[1]
				continue
			}
			switch {
			case line == "Operation aborted." || line == "Error: Operation aborted.":
				abort = true
				continue
			case line == "Is this ok [y/N]:", line == "Is this ok [y/N]: Operation aborted.",
				line == "Is this ok [y/N]: N", strings.HasPrefix(line, "Freed space: "),
				strings.HasPrefix(line, "After this operation, "):
				abort = abort || strings.Contains(line, "Operation aborted.")
				continue
			}
		case header:
			switch line {
			case "Installing:", "Installing dependencies:", "Installing weak dependencies:":
				action = "install"
				continue
			case "Upgrading:", "Upgrading dependencies:":
				action = "upgrade"
				continue
			case "Removing:", "Removing unused dependencies:", "Removing dependent packages:":
				action = "remove"
				continue
			case "Obsoleting:", "Replacing:":
				action = "replace"
				continue
			}
			if action == "" {
				return errPackageParse
			}
			if len(fields) == 3 && fields[0] == "replacing" {
				nameArch := strings.LastIndexByte(fields[1], '.')
				if nameArch < 1 || !addDnfRow(m, "replace", []string{fields[1][:nameArch], fields[1][nameArch+1:], fields[2], "@System"}, "") {
					return errPackageParse
				}
				replaced++
				continue
			}
			if len(fields) >= 5 && fields[0] == "replacing" {
				if !addDnfRow(m, "replace", fields[1:5], strings.Join(fields[5:], " ")) {
					return errPackageParse
				}
				replaced++
				continue
			}
			if len(fields) == 4 {
				pending = fields
				continue
			}
			if len(fields) >= 5 && addDnfRow(m, action, fields[:4], strings.Join(fields[4:], " ")) {
				if action == "replace" {
					replaced++
				} else {
					incrementDnfCount(&rows, action)
				}
				continue
			}
		}
		return errPackageParse
	}
	if nothing && !header && code == 0 {
		return nil
	}
	if !header || !summary || !abort || (code != 0 && code != 1) || len(pending) != 0 || len(m.Packages) == 0 ||
		rows != expected || (expectedReplaced != 0 && replaced != expectedReplaced) {
		return errPackageParse
	}
	return nil
}

func incrementDnfCount(count *packageCounts, action string) {
	switch action {
	case "install":
		count.Install++
	case "upgrade":
		count.Upgrade++
	case "remove":
		count.Remove++
	}
}

func addDnfRow(m *packageManifest, action string, f []string, size string) bool {
	if !packageName.MatchString(f[0]) || !packageName.MatchString(f[1]) || !packageVersion.MatchString(f[2]) ||
		!dnfRepo.MatchString(f[3]) || (size != "" && !dnfRowSize.MatchString(size)) {
		return false
	}
	p := packageChange{Name: f[0], Arch: f[1], Action: action, After: f[2], Origin: f[3], Download: size}
	if action == "replace" {
		// DNF5 reports the outgoing RPM below the upgrade row even when
		// this is an ordinary same-name, same-architecture upgrade.
		for i := len(m.Packages) - 1; i >= 0; i-- {
			old := &m.Packages[i]
			if old.Action != "remove" {
				if old.Action == "upgrade" && old.Name == p.Name && old.Arch == p.Arch && old.Before == "" {
					old.Before = p.After
					return true
				}
				break
			}
		}
	}
	if action == "remove" || action == "replace" {
		p.Action, p.Before, p.After, p.Download = "remove", p.After, "", ""
	}
	m.add(p)
	return true
}

// DNF4's transaction table omits the old EVR on upgrade rows. Read the
// installed versions from the RPM database without querying repositories.
func (t *packageManageTool) dnfBeforeVersions(ctx context.Context, m *packageManifest) error {
	names := make(map[string]bool)
	for _, p := range m.Packages {
		if p.Action == "upgrade" && p.Before == "" {
			names[p.Name+"."+p.Arch] = true
		}
	}
	if len(names) == 0 {
		return nil
	}
	bin, err := t.resolve("rpm")
	if err != nil {
		return err
	}
	r, err := t.command(ctx, []string{bin, "-qa", "--qf", "%{NAME}.%{ARCH}\t%{EVR}\n"}, time.Minute, packagePlanCap)
	if err != nil {
		return err
	}
	out, ok := packageOutput(r)
	if !ok || r.ExitCode() != 0 || len(r.Stderr) != 0 {
		return errPackageParse
	}
	versions := make(map[string][]string)
	for _, line := range strings.Split(out, "\n") {
		if line == "" {
			continue
		}
		name, vers, ok := strings.Cut(line, "\t")
		if !ok || !packageName.MatchString(name) || !packageVersion.MatchString(vers) {
			return errPackageParse
		}
		if names[name] {
			versions[name] = append(versions[name], vers)
		}
	}
	for i, p := range m.Packages {
		if p.Action == "upgrade" && p.Before == "" {
			old := versions[p.Name+"."+p.Arch]
			if len(old) == 0 {
				return errPackageParse
			}
			slices.Sort(old)
			m.Packages[i].Before = strings.Join(old, ", ")
		}
	}
	return nil
}

type brewOutdatedFormula struct {
	Name      string   `json:"name"`
	Installed []string `json:"installed_versions"`
	Current   string   `json:"current_version"`
	Pinned    *bool    `json:"pinned"`
}

func parseBrewOutdated(out string, m *packageManifest) error {
	var doc struct {
		Formulae []brewOutdatedFormula `json:"formulae"`
		Casks    []json.RawMessage     `json:"casks"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || doc.Formulae == nil || doc.Casks == nil || len(doc.Casks) != 0 {
		return errPackageParse
	}
	for _, f := range doc.Formulae {
		if !brewPackageName.MatchString(f.Name) || f.Pinned == nil || !packageVersion.MatchString(f.Current) ||
			len(f.Installed) == 0 || !allPackageNames(f.Installed, packageVersion) {
			return errPackageParse
		}
		if *f.Pinned {
			m.Counts.NotUpgraded++
			continue
		}
		slices.Sort(f.Installed)
		m.add(packageChange{Name: f.Name, Action: "upgrade", Before: strings.Join(f.Installed, ", "), After: f.Current})
	}
	return nil
}

var (
	brewHeading       = regexp.MustCompile(`^==> Would (install|upgrade) (\d+) (?:formulae?|packages?|dependenc(?:y|ies)|dependents?|(?:requested )?outdated packages?)(?: for [a-zA-Z0-9.@_+-]+)?:$`)
	brewSource        = regexp.MustCompile(`^==> (\d+) homebrew/core formulae? that would build from source:?$`)
	brewRow           = regexp.MustCompile(`^(\S+)\s+(\S+)(?:\s+->\s+(\S+))?(?:\s+\((` + packageSize + `)\))?$`)
	brewInstalled     = regexp.MustCompile(`^Warning: [a-zA-Z0-9/_.@+-]+ [a-zA-Z0-9_.+,:~-]+ is already installed and up-to-date\.$|^Warning: [a-zA-Z0-9/_.@+-]+ [a-zA-Z0-9_.+,:~-]+ already installed$`)
	brewReinstallHint = regexp.MustCompile(`^To reinstall [a-zA-Z0-9_.@+-]+, run:$|^brew reinstall [a-zA-Z0-9_.@+-]+$`)
)

func parseBrewManifest(out, stderr string, m *packageManifest) error {
	known := false
	untrustedTapNotice := false
	for _, raw := range strings.Split(stderr, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case line == "":
		case line == "Warning: The following taps are not trusted:":
			untrustedTapNotice = true
		case untrustedTapNotice && line == "https://docs.brew.sh/Tap-Trust":
			untrustedTapNotice = false
		case untrustedTapNotice:
		case brewInstalled.MatchString(line):
			known = true
		case known && brewReinstallHint.MatchString(line):
		default:
			return errPackageParse
		}
	}
	remaining, action := 0, ""
	seen := make(map[string]packageChange)
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if remaining == 0 {
			if known && (strings.HasPrefix(line, "==> Downloading https://ghcr.io/v2/homebrew/") ||
				strings.HasPrefix(line, "Already downloaded: ")) {
				continue
			}
			if f := brewHeading.FindStringSubmatch(line); f != nil && m.Verb != "remove" {
				n, err := strconv.Atoi(f[2])
				if err != nil || n <= 0 {
					return errPackageParse
				}
				remaining, action, known = n, f[1], true
				continue
			}
			if f := brewSource.FindStringSubmatch(line); f != nil && m.Verb != "remove" {
				n, err := strconv.Atoi(f[1])
				if err != nil || n <= 0 {
					return errPackageParse
				}
				remaining, action = n, "source"
				continue
			}
			if m.Verb == "remove" && strings.HasPrefix(line, "Would uninstall ") {
				f := strings.Fields(strings.TrimPrefix(line, "Would uninstall "))
				if len(f) != 2 || !brewPackageName.MatchString(f[0]) || !packageVersion.MatchString(f[1]) {
					return errPackageParse
				}
				m.add(packageChange{Name: f[0], Action: "remove", Before: f[1]})
				known = true
				continue
			}
			return errPackageParse
		}
		remaining--
		if action == "source" && brewPackageName.MatchString(line) {
			continue
		}
		f := brewRow.FindStringSubmatch(line)
		if f == nil || !brewPackageName.MatchString(f[1]) || !packageVersion.MatchString(f[2]) ||
			(action == "upgrade" && !packageVersion.MatchString(f[3])) ||
			(action == "install" && f[3] != "") || action == "source" {
			return errPackageParse
		}
		p := packageChange{Name: f[1], Action: action, After: f[2], Download: f[4]}
		if action == "upgrade" {
			p.Before, p.After = f[2], f[3]
		}
		if i := strings.LastIndexByte(p.Name, '/'); i >= 0 {
			p.Origin = p.Name[:i]
		}
		if prior, ok := seen[p.Name]; ok {
			// Brew can print an upgrade twice (section and final summary).
			if prior.Action != p.Action || prior.Before != p.Before || prior.After != p.After ||
				(prior.Download != "" && p.Download != "" && prior.Download != p.Download) {
				return errPackageParse
			}
			if p.Download == "" {
				p.Download = prior.Download
			}
		}
		seen[p.Name] = p
	}
	if remaining != 0 || !known || untrustedTapNotice {
		return errPackageParse
	}
	for _, p := range seen {
		m.add(p)
	}
	return nil
}

var (
	restartUnit       = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.@:-]*\.service$`)
	needrestartKernel = regexp.MustCompile(`^NEEDRESTART-KSTA: ([0-3])$`)
)

func (t *packageManageTool) restartReport(ctx context.Context, a packageOperation) string {
	unavailable := "Restart status unavailable"
	var units []string
	reboot := "unknown"
	switch a.Manager {
	case "apt":
		bin, err := t.resolve("needrestart")
		if err != nil {
			return unavailable + " (needrestart missing or untrusted)."
		}
		r, err := t.command(ctx, []string{bin, "-b", "-r", "l"}, time.Minute, packagePlanCap)
		if err != nil || r.ExitCode() != 0 {
			return unavailable + " (needrestart failed)."
		}
		out, ok := packageOutput(r)
		if !ok {
			return unavailable + " (incomplete needrestart output)."
		}
		units, reboot = parseNeedrestart(out)
	case "dnf":
		// DNF4 exits 0 after listing services; DNF5 exits 1 when it lists
		// any. The reboot query runs either way.
		argv := []string{a.binary, "needs-restarting"}
		var serviceNote string
		r, err := t.command(ctx, append(slices.Clone(argv), "-s"), time.Minute, packagePlanCap)
		out, ok := "", false
		if err == nil {
			out, ok = packageOutput(r)
		}
		fields := strings.Fields(out)
		switch {
		case err != nil || (r.ExitCode() != 0 && (r.ExitCode() != 1 || len(fields) == 0)):
			serviceNote = "service check unavailable"
		case !ok:
			serviceNote = "incomplete service list"
		case slices.ContainsFunc(fields, func(u string) bool { return !restartUnit.MatchString(u) }):
			serviceNote = "unrecognized service list"
		default:
			units = fields
		}
		r, err = t.command(ctx, append(argv, "-r"), time.Minute, packagePlanCap)
		if err == nil {
			switch r.ExitCode() {
			case 0:
				reboot = "no"
			case 1:
				if strings.Contains(string(r.Stdout), "Reboot is required") && len(r.Stderr) == 0 {
					reboot = "yes"
				}
			}
		}
		if serviceNote != "" {
			return "Services needing restart: unknown (dnf needs-restarting " + serviceNote + "). Reboot required: " + reboot + "."
		}
	default:
		return unavailable + " (no Homebrew restart helper)."
	}
	slices.Sort(units)
	units = slices.Compact(units)
	services := strings.Join(units[:min(len(units), 16)], ", ")
	if len(units) == 0 {
		services = "none reported"
	} else if len(units) > 16 {
		services += fmt.Sprintf(" (+%d more)", len(units)-16)
	}
	return "Services needing restart: " + services + ". Reboot required: " + reboot + "."
}

func parseNeedrestart(out string) (units []string, reboot string) {
	reboot = "unknown"
	for _, line := range strings.Split(out, "\n") {
		if unit, ok := strings.CutPrefix(line, "NEEDRESTART-SVC: "); ok && restartUnit.MatchString(unit) {
			units = append(units, unit)
		}
		if f := needrestartKernel.FindStringSubmatch(line); f != nil {
			switch f[1] {
			case "1":
				reboot = "no"
			case "2", "3":
				reboot = "yes"
			}
		}
	}
	return units, reboot
}
