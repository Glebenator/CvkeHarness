package tools

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/securitypolicy"
)

func packageFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "package_manage", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestPackageParsers(t *testing.T) {
	for _, tc := range []struct {
		name string
		want packageCounts
		size string
	}{
		{"apt-upgrade.txt", packageCounts{Install: 1, Upgrade: 1, Remove: 1, NotUpgraded: 1}, "112 kB"},
		{"apt-install.txt", packageCounts{Install: 3, NotUpgraded: 67}, ""},
		{"apt-empty.txt", packageCounts{}, ""},
		{"apt-phased.txt", packageCounts{NotUpgraded: 2}, ""},
		{"apt-unprivileged.txt", packageCounts{Install: 1, NotUpgraded: 67}, ""},
		{"apt-trixie-upgrades.txt", packageCounts{Upgrade: 67}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var m packageManifest
			if err := parseAptManifest(packageFixture(t, tc.name), &m); err != nil || m.Counts != tc.want || m.Download != tc.size {
				t.Fatalf("parse = %+v, %v", m, err)
			}
			if tc.size != "" && (m.Packages[2].Before != "3.0.0" || m.Packages[2].After != "3.0.1" ||
				m.Packages[2].Origin != "Debian:13/stable, Debian-Security:13/stable-security") {
				t.Fatalf("upgrade row = %+v", m.Packages[2])
			}
		})
	}
	t.Run("dnf-check-update", func(t *testing.T) {
		var m packageManifest
		out := packageFixture(t, "dnf-check-update.txt")
		if err := parseDnfCandidates(out, 100, &m); err != nil || m.Counts.Upgrade != 2 ||
			m.Packages[0].After != "1:3.2.2-3.fc40" || m.Packages[0].Origin != "updates" {
			t.Fatalf("parse = %+v, %v", m, err)
		}
		if err := parseDnfCandidates(out, 1, &packageManifest{}); !errors.Is(err, errPackageParse) {
			t.Fatalf("unrecognized exit = %v", err)
		}
	})
	t.Run("dnf-transaction", func(t *testing.T) {
		var m packageManifest
		err := parseDnfManifest(packageFixture(t, "dnf-transaction.txt"), "Operation aborted.", 1, &m)
		if err != nil || m.Counts != (packageCounts{Install: 1, Upgrade: 1, Remove: 2}) ||
			m.Download != "69 k" || m.Packages[1].Name != "old" || m.Packages[1].Before != "1.0-1.fc40" {
			t.Fatalf("parse = %+v, %v", m, err)
		}
	})
	t.Run("dnf5-upgrade", func(t *testing.T) {
		var m packageManifest
		err := parseDnfManifest(packageFixture(t, "dnf5-upgrade.txt"), "Operation aborted by the user.", 1, &m)
		if err != nil || m.Counts != (packageCounts{Upgrade: 1}) ||
			m.Download != "69 KiB" || m.Packages[0].Before != "0:3.2.2-2.fc43" {
			t.Fatalf("parse = %+v, %v", m, err)
		}
	})
	t.Run("brew-outdated", func(t *testing.T) {
		var m packageManifest
		if err := parseBrewOutdated(packageFixture(t, "brew-outdated.json"), &m); err != nil ||
			m.Counts != (packageCounts{Upgrade: 1, NotUpgraded: 1}) || m.Packages[0].Before != "3.6.0, 3.6.1" ||
			m.Packages[0].After != "3.6.2" {
			t.Fatalf("parse = %+v, %v", m, err)
		}
	})
	t.Run("brew-install", func(t *testing.T) {
		m := packageManifest{Verb: "install"}
		if err := parseBrewManifest(packageFixture(t, "brew-install.txt"), "", &m); err != nil ||
			m.Counts.Install != 2 || !slices.ContainsFunc(m.Packages, func(p packageChange) bool {
			return p.Name == "hello" && p.After == "2.12.3" && p.Download == "54.6KB"
		}) {
			t.Fatalf("parse = %+v, %v", m, err)
		}
	})
}

func TestPackageParsersFailClosed(t *testing.T) {
	apt := packageFixture(t, "apt-install.txt")
	dnf := packageFixture(t, "dnf-transaction.txt")
	brew := packageFixture(t, "brew-install.txt")
	for name, err := range map[string]error{
		"apt empty":        parseAptManifest("", &packageManifest{}),
		"apt partial":      parseAptManifest(apt[:strings.LastIndex(apt, "Conf")], &packageManifest{}),
		"apt extra":        parseAptManifest(apt+"Purg cowsay [2.0]\n", &packageManifest{}),
		"dnf no abort":     parseDnfManifest(dnf, "", 1, &packageManifest{}),
		"dnf missing row":  parseDnfManifest(strings.Replace(dnf, " legacy", " unknowable legacy", 1), "Operation aborted.", 1, &packageManifest{}),
		"dnf no rows":      parseDnfCandidates("Last metadata expiration check: 0:00:03 ago.\n", 100, &packageManifest{}),
		"brew missing key": parseBrewOutdated(`{"formulae":[]}`, &packageManifest{}),
		"brew truncated":   parseBrewManifest(brew[:strings.LastIndex(brew, "gettext")], "", &packageManifest{}),
		"brew unknown":     parseBrewManifest(brew+"Would do something else\n", "", &packageManifest{}),
		"brew blank":       parseBrewManifest("", "", &packageManifest{}),
	} {
		if !errors.Is(err, errPackageParse) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

type fakePackageTools struct {
	dir, log string
	tool     *packageManageTool
}

func packageFakes(t *testing.T, goos string) fakePackageTools {
	t.Helper()
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("fake executables use POSIX sh")
	}
	dir := t.TempDir()
	f := fakePackageTools{dir: dir, log: filepath.Join(dir, "calls")}
	f.tool = NewPackageManage(PackageManageConfig{GOOS: goos, TrustedPath: []string{dir}, Host: "debian-lab"}).(*packageManageTool)
	f.tool.euid = func() int { return 0 }
	if goos == "darwin" {
		f.tool.euid = func() int { return 501 }
	}
	return f
}

func (f fakePackageTools) binary(t *testing.T, name, script string) string {
	t.Helper()
	log := `{ printf '%s' "${0##*/}"; for arg in "$@"; do printf '\t%s' "$arg"; done; printf '\n'; } >> ` + strconv.Quote(f.log)
	path := filepath.Join(f.dir, name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+log+"\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func (f fakePackageTools) calls(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(f.log)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return string(b)
}

func fakePackageOutput(out string) string {
	return "/bin/cat <<'PACKAGE_OUTPUT'\n" + out + "PACKAGE_OUTPUT\n"
}

func (f fakePackageTools) apt(t *testing.T, fixture string) {
	t.Helper()
	f.binary(t, "apt-get", "if [ \"$1\" = -s ]; then\n"+fakePackageOutput(packageFixture(t, fixture))+
		"else\n printf 'applied %s %s\\n' \"$DEBIAN_FRONTEND\" \"$NEEDRESTART_MODE\"\nfi")
	f.dpkgAfter(t, fixture)
}

// dpkgAfter fakes dpkg-query: the essential flags, and the installed
// versions a correct application of fixture leaves.
func (f fakePackageTools) dpkgAfter(t *testing.T, fixture string) {
	t.Helper()
	var m packageManifest
	_ = parseAptManifest(packageFixture(t, fixture), &m)
	var rows strings.Builder
	for _, p := range m.Packages {
		if p.Action != "remove" {
			fmt.Fprintf(&rows, "%s\tarm64\t%s\tii \n", p.Name, p.After)
		}
	}
	f.binary(t, "dpkg-query", "case \"$2\" in *Essential*) printf 'bash\\tyes\\nnginx\\t\\n';; *) "+
		fakePackageOutput(rows.String())+";; esac")
}

func runPackageTest(t *testing.T, tool Tool, raw json.RawMessage) Result {
	t.Helper()
	result, err := tool.Run(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func packageReviewFor(t *testing.T, tool *packageManageTool, raw json.RawMessage) approval.EffectCard {
	t.Helper()
	card, err := tool.Review(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	return card
}

func TestPackageEffectsAndInvalidNames(t *testing.T) {
	f := packageFakes(t, "linux")
	f.apt(t, "apt-single.txt")
	for _, raw := range []string{
		`{"action":"install","packages":["--assume-yes"]}`,
		`{"action":"install","packages":["nginx;systemctl"]}`,
		`{"action":"install","packages":["git+https://example.com/evil"]}`,
		`{"action":"install","packages":["./nginx.deb"]}`,
		`{"action":"install","packages":["nginx.deb"]}`,
		`{"action":"install","packages":["nginx package"]}`,
		`{"action":"install","packages":["nginx-"]}`,
		`{"action":"remove","packages":["nginx:amd64+"]}`,
		`{"action":"upgrade","packages":[]}`,
		`{"action":"upgrade","all":true,"packages":["nginx"]}`,
		`{"action":"install","all":true}`,
		`{"action":"plan","snapshot":true}`,
		`{"action":"plan","plan_digest":"model supplied"}`,
		`{"action":"plan","snapshot":null}`,
	} {
		a := json.RawMessage(raw)
		if f.tool.Precheck(a) == nil {
			t.Errorf("accepted %s", raw)
		}
		if _, err := f.tool.Effects(a); err == nil {
			t.Errorf("classified %s", raw)
		}
	}
	effects, err := f.tool.Effects(json.RawMessage(`{"action":"install","packages":["libfoo1:arm64=1:2.1~rc1-1"]}`))
	if err != nil || len(effects) != 2 || effects[0].Setting != securitypolicy.SettingPackageChanges ||
		effects[1].Setting != securitypolicy.SettingPrivilegeEscalation {
		t.Fatalf("effects = %+v, %v", effects, err)
	}
	if log := f.calls(t); log != "" {
		t.Fatalf("started processes: %s", log)
	}

	windows := NewPackageManage(PackageManageConfig{GOOS: "windows"})
	_, err = windows.Run(context.Background(), json.RawMessage(`{"action":"plan"}`))
	if !errors.Is(err, ErrNotApprovable) || !strings.Contains(err.Error(), "unsupported on this OS") {
		t.Fatalf("Windows refusal = %v", err)
	}
}

func TestPackagePlansAndArgv(t *testing.T) {
	cases := []struct {
		manager, goos, action, packages, extra, dry, apply string
	}{
		{"apt", "linux", "plan", "nginx", "", "-s -o APT::Get::allow-remove-essential=false install nginx", ""},
		{"apt", "linux", "plan", "", "", "-s -o APT::Get::allow-remove-essential=false dist-upgrade", ""},
		{"apt", "linux", "install", "nginx", "", "-s -o APT::Get::allow-remove-essential=false install nginx", "-y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=120 -o APT::Get::allow-remove-essential=false install nginx"},
		{"apt", "linux", "upgrade", "nginx", "", "-s -o APT::Get::allow-remove-essential=false --only-upgrade install nginx", "-y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=120 -o APT::Get::allow-remove-essential=false --only-upgrade install nginx"},
		{"apt", "linux", "upgrade", "", `,"all":true`, "-s -o APT::Get::allow-remove-essential=false dist-upgrade", "-y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=120 -o APT::Get::allow-remove-essential=false dist-upgrade"},
		{"apt", "linux", "remove", "nginx", "", "-s -o APT::Get::allow-remove-essential=false remove nginx", "-y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=120 -o APT::Get::allow-remove-essential=false remove nginx"},
		{"dnf", "linux", "plan", "nginx", "", "--color=never --cacheonly --assumeno install nginx", ""},
		{"dnf", "linux", "plan", "", "", "--color=never --cacheonly check-update", ""},
		{"dnf", "linux", "install", "nginx", "", "--color=never --cacheonly --assumeno install nginx", "--color=never --setopt=metadata_expire=-1 --setopt=*.metadata_expire=-1 --setopt=check_config_file_age=False -y install nginx"},
		{"dnf", "linux", "upgrade", "nginx-1.0", "", "--color=never --cacheonly --assumeno upgrade nginx-1.0", "--color=never --setopt=metadata_expire=-1 --setopt=*.metadata_expire=-1 --setopt=check_config_file_age=False -y upgrade nginx-1.0"},
		{"dnf", "linux", "upgrade", "", `,"all":true`, "--color=never --cacheonly --assumeno upgrade", "--color=never --setopt=metadata_expire=-1 --setopt=*.metadata_expire=-1 --setopt=check_config_file_age=False -y upgrade"},
		{"dnf", "linux", "remove", "nginx", "", "--color=never --cacheonly --assumeno remove nginx", "--color=never --setopt=metadata_expire=-1 --setopt=*.metadata_expire=-1 --setopt=check_config_file_age=False -y remove nginx"},
		{"brew", "darwin", "plan", "hello", "", "install --formula --dry-run hello", ""},
		{"brew", "darwin", "plan", "", "", "outdated --json=v2 --formula", ""},
		{"brew", "darwin", "install", "hello", "", "install --formula --dry-run hello", "install --formula hello"},
		{"brew", "darwin", "upgrade", "hello", "", "upgrade --formula --dry-run hello", "upgrade --formula hello"},
		{"brew", "darwin", "upgrade", "", `,"all":true`, "upgrade --formula --dry-run", "upgrade --formula"},
		{"brew", "darwin", "remove", "hello", "", "uninstall --formula --dry-run hello", "uninstall --formula hello"},
	}
	for _, c := range cases {
		t.Run(c.manager+"/"+c.action+"/"+c.packages, func(t *testing.T) {
			f := packageFakes(t, c.goos)
			f.binary(t, packageBinaryName[c.manager], "exit 0")
			raw := `{"action":` + strconv.Quote(c.action) + c.extra
			if c.packages != "" {
				raw += `,"packages":[` + strconv.Quote(c.packages) + "]"
			}
			a, err := f.tool.operation(json.RawMessage(raw + "}"))
			if err != nil {
				t.Fatal(err)
			}
			if dry := strings.Join(a.argv(true)[1:], " "); dry != c.dry {
				t.Errorf("dry = %s, want %s", dry, c.dry)
			}
			if c.apply != "" {
				argv, _, err := f.tool.applyArgv(a, packageManifest{})
				if err != nil || strings.Join(argv[1:], " ") != c.apply {
					t.Errorf("apply = %v, %v, want %s", argv, err, c.apply)
				}
			}
		})
	}
}

func TestPackagePlanRunsReadOnly(t *testing.T) {
	f := packageFakes(t, "linux")
	f.apt(t, "apt-install.txt")
	raw := json.RawMessage(`{"action":"plan","packages":["jq"]}`)
	card := packageReviewFor(t, f.tool, raw)
	if !card.DryRun || approval.MinimumTier(card) != approval.Tier0 ||
		len(card.Effects) != 1 || card.Effects[0].Setting != securitypolicy.SettingReadCommands {
		t.Fatalf("plan card = %+v", card)
	}
	got := runPackageTest(t, f.tool, raw)
	var m packageManifest
	if err := json.Unmarshal([]byte(got.Output), &m); err != nil || m.Counts.Install != 3 || got.Taint != "" {
		t.Fatalf("run = %+v, manifest = %+v, err = %v", got, m, err)
	}
	if log := f.calls(t); strings.Count(log, "apt-get\t-s\t") != 2 || strings.Contains(log, "\t-y\t") {
		t.Fatalf("unexpected commands: %s", log)
	}
}

func TestPackagePlanListingRemovalsIsTier0(t *testing.T) {
	f := packageFakes(t, "linux")
	f.apt(t, "apt-upgrade.txt")
	raw := json.RawMessage(`{"action":"plan","all":true}`)
	card := packageReviewFor(t, f.tool, raw)
	removes := slices.ContainsFunc(card.Changes, func(c approval.Change) bool { return c.Action == "remove" })
	if !removes || !card.DryRun || approval.MinimumTier(card) != approval.Tier0 || card.Tier != approval.Tier0 {
		t.Fatalf("plan listing removals: removes=%v card=%+v", removes, card)
	}
	for _, e := range card.Effects {
		if e.Setting != securitypolicy.SettingReadCommands {
			t.Fatalf("plan effect %+v is not read-class", e)
		}
	}
	// A plan needs no recorded review and leaves none behind.
	if len(f.tool.reviews) != 0 {
		t.Fatalf("plan recorded a review")
	}
	if _, err := f.tool.Run(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
}

func TestPackageDnfCheckUpdateExit100(t *testing.T) {
	f := packageFakes(t, "linux")
	f.binary(t, "dnf", fakePackageOutput(packageFixture(t, "dnf-check-update.txt"))+"exit 100")
	f.binary(t, "rpm", "printf 'openssl.x86_64\\t1:3.2.2-1.fc40\\nsqlite.x86_64\\t3.45.1-1.fc40\\n'")
	got := runPackageTest(t, f.tool, json.RawMessage(`{"action":"plan"}`))
	var m packageManifest
	if err := json.Unmarshal([]byte(got.Output), &m); err != nil || !m.Candidates || m.Counts.Upgrade != 2 ||
		m.Packages[0].Before != "1:3.2.2-1.fc40" {
		t.Fatalf("run = %+v, manifest = %+v, err = %v", got, m, err)
	}
}

func packageTestRunningRelease() string {
	b, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	if release := strings.TrimSpace(string(b)); release != "" {
		return release
	}
	return "6.12.0-1-arm64"
}

func TestPackageProtectionAndSnapshotUnavailable(t *testing.T) {
	f := packageFakes(t, "linux")
	f.apt(t, "apt-remove.txt")
	f.binary(t, "dnf", "exit 41")
	for _, raw := range []string{
		`{"action":"remove","packages":["apt"]}`,
		`{"action":"remove","packages":["sudo:arm64=1.9"]}`,
		`{"action":"remove","packages":["bash"]}`,
		`{"action":"remove","packages":["linux-image-` + packageTestRunningRelease() + `"]}`,
		`{"action":"remove","manager":"dnf","packages":["dnf-4.14"]}`,
		`{"action":"remove","manager":"dnf","packages":["sudo.x86_64"]}`,
	} {
		err := f.tool.Precheck(json.RawMessage(raw))
		if !errors.Is(err, ErrNotApprovable) {
			t.Errorf("%s: %v", raw, err)
		}
	}
	raw := json.RawMessage(`{"action":"upgrade","all":true,"snapshot":true}`)
	if _, err := f.tool.Review(context.Background(), raw); err == nil || !strings.Contains(err.Error(), "snapshot unavailable") {
		t.Fatalf("snapshot review = %v", err)
	}
	if log := f.calls(t); strings.Contains(log, "apt-get") || strings.Contains(log, "dnf") {
		t.Fatalf("solver ran before refusal: %s", log)
	}

	out := strings.ReplaceAll(packageFixture(t, "apt-remove.txt"), "nginx", "bash")
	f.binary(t, "apt-get", fakePackageOutput(out))
	raw = json.RawMessage(`{"action":"remove","packages":["nginx"]}`)
	if _, err := f.tool.Review(context.Background(), raw); !errors.Is(err, ErrNotApprovable) ||
		!strings.Contains(err.Error(), "essential package bash") {
		t.Fatalf("dependency removal review = %v", err)
	}
}

func TestPackageReviewBinding(t *testing.T) {
	f := packageFakes(t, "linux")
	f.apt(t, "apt-single.txt")
	ctx := context.Background()
	old := json.RawMessage(`{"action":"upgrade","packages":["nginx"]}`)
	other := bytes.Clone(old)

	// Run without a prior review of these exact bytes is refused.
	if _, err := f.tool.Run(ctx, old); !errors.Is(err, errPackageUnreviewed) {
		t.Fatalf("unreviewed call = %v", err)
	}
	packageReviewFor(t, f.tool, old)
	if _, err := f.tool.Run(ctx, json.RawMessage(`{"action":"upgrade","packages":["nginx"] }`)); !errors.Is(err, errPackageUnreviewed) {
		t.Fatalf("different argument bytes borrowed a review: %v", err)
	}
	// The key is the bytes, not the buffer: an identical copy matches, and
	// a newer review of the same bytes replaces the older one.
	f.apt(t, "apt-upgrade.txt")
	packageReviewFor(t, f.tool, other)
	f.apt(t, "apt-single.txt")
	if _, err := f.tool.Run(ctx, old); !errors.Is(err, errPackageDrift) {
		t.Fatalf("changed plan = %v", err)
	}
	if _, err := f.tool.Run(ctx, old); !errors.Is(err, errPackageUnreviewed) {
		t.Fatalf("review not consumed on refusal = %v", err)
	}
	if log := f.calls(t); strings.Contains(log, "\t-y\t") {
		t.Fatalf("drift applied: %s", log)
	}

	// The table is bounded: the oldest pending review is evicted.
	first := json.RawMessage(`{"action":"upgrade","packages":["nginx"],"manager":"apt"}`)
	packageReviewFor(t, f.tool, first)
	for i := range maxPendingPlanReviews {
		f.tool.recordReview(json.RawMessage(fmt.Sprintf(`{"n":%d}`, i)), [32]byte{}, time.Now().Add(packageReviewTTL))
	}
	if _, err := f.tool.Run(ctx, first); !errors.Is(err, errPackageUnreviewed) {
		t.Fatalf("evicted review still applies: %v", err)
	}
	if n := len(f.tool.reviews); n > maxPendingPlanReviews {
		t.Fatalf("%d pending reviews", n)
	}
	f.tool.reviews = map[[32]byte]planReview{}

	// An expired review is refused.
	packageReviewFor(t, f.tool, old)
	key := sha256.Sum256(old)
	f.tool.reviews[key] = planReview{digest: f.tool.reviews[key].digest, expires: time.Now().Add(-time.Second)}
	if _, err := f.tool.Run(ctx, old); !errors.Is(err, errPackageUnreviewed) {
		t.Fatalf("expired review = %v", err)
	}
	packageReviewFor(t, f.tool, other)

	// Concurrent consumers of one review can apply at most once.
	var wg sync.WaitGroup
	var errs [2]error
	for i := range errs {
		wg.Go(func() { _, errs[i] = f.tool.Run(ctx, other) })
	}
	wg.Wait()
	if (errs[0] == nil) == (errs[1] == nil) {
		t.Fatalf("concurrent runs = %v", errs)
	}
	if log := f.calls(t); strings.Count(log, "\t-y\t") != 1 {
		t.Fatalf("unexpected apply count: %s", log)
	}
}

func TestPackageApplyInhibitSudoAndRestart(t *testing.T) {
	f := packageFakes(t, "linux")
	f.apt(t, "apt-single.txt")
	f.tool.euid = func() int { return 501 }
	inhibit := f.binary(t, "systemd-inhibit", "while [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"")
	f.binary(t, "needrestart", fakePackageOutput("NEEDRESTART-VER: 3.6\nNEEDRESTART-KSTA: 3\nNEEDRESTART-SVC: sshd.service\nNEEDRESTART-SVC: nginx.service\n"))
	// The production elevation adapter must accept both fixed shapes; no
	// env (or other launcher) is nested inside sudo (I2).
	f.tool.resolveSudo = proc.SudoArgv
	a, err := f.tool.operation(json.RawMessage(`{"action":"upgrade","packages":["nginx"]}`))
	if err != nil {
		t.Fatal(err)
	}
	m, err := f.tool.manifest(t.Context(), a)
	if err != nil {
		t.Fatal(err)
	}
	real, _, err := f.tool.applyArgv(a, m)
	switch {
	case errors.Is(err, proc.ErrSudoDenied) && strings.Contains(err.Error(), "sudo"):
		t.Logf("no pinned system sudo here: %v", err)
	case err != nil:
		t.Fatalf("proc.SudoArgv refused the inhibited shape: %v", err)
	default:
		if real[1] != "-n" || real[2] != "--" || real[3] != inhibit || slices.ContainsFunc(real, func(s string) bool { return filepath.Base(s) == "env" || strings.Contains(s, "DEBIAN_FRONTEND") }) {
			t.Fatalf("proc.SudoArgv = %q", real)
		}
	}
	must(t, os.Remove(inhibit))
	if bare, _, err := f.tool.applyArgv(a, m); err == nil && (bare[3] != filepath.Join(f.dir, "apt-get") || slices.Contains(bare, inhibit)) {
		t.Fatalf("uninhibited shape = %q", bare)
	} else if err != nil && !errors.Is(err, proc.ErrSudoDenied) {
		t.Fatalf("proc.SudoArgv refused the plain shape: %v", err)
	}
	f.binary(t, "systemd-inhibit", "while [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"")

	// Execution goes through a fake launcher with another basename, so
	// proc's launcher guard keeps rejecting every fake called "sudo".
	sudo := f.binary(t, "fake-sudo", "shift 2\nexec \"$@\"")
	f.tool.resolveSudo = func(tier proc.Tier, argv []string) ([]string, error) {
		if _, err := proc.SudoArgv(tier, argv); err != nil && !errors.Is(err, proc.ErrSudoDenied) {
			t.Fatalf("proc.SudoArgv(%q) = %v", argv, err)
		}
		if tier != proc.TierB || !slices.Equal(argv[:3], []string{"sudo", "-n", "--"}) {
			t.Fatalf("bad sudo request %s %q", tier, argv)
		}
		return append([]string{sudo}, argv[1:]...), nil
	}
	raw := json.RawMessage(`{"action":"upgrade","packages":["nginx"]}`)
	card := packageReviewFor(t, f.tool, raw)
	if !strings.HasPrefix(card.Command, sudo+" -n -- ") || !strings.Contains(card.Command, `"--why=Applying package changes"`) ||
		!strings.HasSuffix(card.Command, "--only-upgrade install nginx=1.26.3") {
		t.Fatalf("card command = %s", card.Command)
	}
	got, err := f.tool.Run(context.Background(), raw)
	if err != nil || got.Failed || !strings.Contains(got.Output, "Services needing restart: nginx.service, sshd.service. Reboot required: yes.") ||
		!strings.Contains(got.Output, "applied noninteractive l") || !strings.Contains(got.Output, "Verified: the installed versions match the reviewed plan.") {
		t.Fatalf("run = %+v, %v", got, err)
	}
	log := strings.ReplaceAll(f.calls(t), filepath.Clean(f.dir)+string(filepath.Separator), "")
	if !strings.Contains(log, "fake-sudo\t-n\t--\tsystemd-inhibit\t--what=shutdown:sleep:idle\t--mode=block\t--who=cvkeharness\t--why=Applying package changes\t--\tapt-get\t-y\t-o\tDpkg::Options::=--force-confdef\t") ||
		!strings.Contains(log, "needrestart\t-b\t-r\tl\n") || strings.Contains(log, "\tenv\t") {
		t.Fatalf("unexpected log:\n%s", log)
	}
}

// Without systemd-inhibit the card and the result say so (Q5).
func TestPackageMissingInhibitIsStated(t *testing.T) {
	f := packageFakes(t, "linux")
	f.apt(t, "apt-single.txt")
	raw := json.RawMessage(`{"action":"upgrade","packages":["nginx"]}`)
	card := packageReviewFor(t, f.tool, raw)
	res := runPackageTest(t, f.tool, raw)
	for _, text := range []string{card.Summary, res.Output} {
		if !strings.Contains(text, packageNoInhibit) {
			t.Fatalf("missing inhibit note in %q", text)
		}
	}
}

// The transaction applies the reviewed versions, and a different installed
// result is reported as a failure (I1).
func TestPackageAppliesAndVerifiesReviewedVersions(t *testing.T) {
	f := packageFakes(t, "linux")
	f.apt(t, "apt-single.txt")
	raw := json.RawMessage(`{"action":"upgrade","packages":["nginx"]}`)
	packageReviewFor(t, f.tool, raw)
	if res := runPackageTest(t, f.tool, raw); res.Failed || !strings.Contains(f.calls(t), "\tinstall\tnginx=1.26.3\n") {
		t.Fatalf("run = %+v\n%s", res, f.calls(t))
	}
	f.binary(t, "dpkg-query", "case \"$2\" in *Essential*) printf 'bash\\tyes\\n';; *) printf 'nginx\\tarm64\\t1.27.0\\tii \\n';; esac")
	packageReviewFor(t, f.tool, raw)
	res := runPackageTest(t, f.tool, raw)
	if !res.Failed || !strings.Contains(res.FailDetail, "nginx is 1.27.0, reviewed 1.26.3") || !strings.Contains(res.Output, "NOT AS REVIEWED") {
		t.Fatalf("mismatch = %+v", res)
	}
}

type testPackageSnapshot func(context.Context, string) (string, error)

func (f testPackageSnapshot) Snapshot(ctx context.Context, label string) (string, error) {
	return f(ctx, label)
}

func TestPackageSnapshotBeforeApply(t *testing.T) {
	f := packageFakes(t, "linux")
	f.apt(t, "apt-single.txt")
	f.tool.btrfsRoot = func() bool { return true }
	f.tool.cfg.Snapshotter = testPackageSnapshot(func(_ context.Context, label string) (string, error) {
		log := f.calls(t)
		if label != "cvkeharness-package-upgrade" || strings.Count(log, "apt-get\t-s\t") != 2 || strings.Contains(log, "\t-y\t") {
			t.Fatalf("snapshot ordering = %s, %s", label, log)
		}
		return "snapshot-42", nil
	})
	raw := json.RawMessage(`{"action":"upgrade","packages":["nginx"],"snapshot":true}`)
	card := packageReviewFor(t, f.tool, raw)
	if card.Reversibility != approval.Recoverable || card.Tier != approval.Tier1 {
		t.Fatalf("snapshot card = %+v", card)
	}
	res, err := f.tool.Run(context.Background(), raw)
	if err != nil || !strings.Contains(res.Output, "Pre-change snapshot snapshot-42") ||
		!strings.Contains(res.Output, "Restart status unavailable") || res.Taint != "package_manage:apt" {
		t.Fatalf("snapshot run = %+v, %v", res, err)
	}
}

func TestPackageBrewReportsVersionDriftAfterApply(t *testing.T) {
	f := packageFakes(t, "darwin")
	f.binary(t, "brew", "if [ \"$3\" = --dry-run ]; then\n"+fakePackageOutput(packageFixture(t, "brew-install.txt"))+
		"elif [ \"$1\" = list ]; then\n"+fakePackageOutput("hello 2.12.4\ngettext 0.26\n")+"fi")
	raw := json.RawMessage(`{"action":"install","packages":["hello"]}`)
	packageReviewFor(t, f.tool, raw)
	res, err := f.tool.Run(t.Context(), raw)
	if err != nil || !res.Failed || !strings.Contains(res.Output, "NOT AS REVIEWED") ||
		!strings.Contains(res.Output, "hello is 2.12.4, reviewed 2.12.3") {
		t.Fatalf("unreviewed version after apply: %+v, %v", res, err)
	}
}

func TestPackageBrewAndDnfApply(t *testing.T) {
	t.Run("brew", func(t *testing.T) {
		f := packageFakes(t, "darwin")
		f.binary(t, "brew", "if [ \"$3\" = --dry-run ]; then\n"+fakePackageOutput(packageFixture(t, "brew-install.txt"))+
			"elif [ \"$1\" = list ]; then\n"+fakePackageOutput("hello 2.12.3\ngettext 0.26\n")+
			"else\n printf 'Applied with NONINTERACTIVE=%s\\n' \"$NONINTERACTIVE\"\nfi")
		raw := json.RawMessage(`{"action":"install","packages":["hello"]}`)
		card := packageReviewFor(t, f.tool, raw)
		if len(card.Changes) != 2 || len(card.Effects) != 1 || !strings.HasSuffix(card.Command, "brew install --formula hello") {
			t.Fatalf("card = %+v", card)
		}
		res := runPackageTest(t, f.tool, raw)
		if !strings.Contains(res.Output, "Applied with NONINTERACTIVE=1") || !strings.Contains(res.Output, "Verified:") || res.Taint != "package_manage:brew" {
			t.Fatalf("result = %+v", res)
		}
		if log := f.calls(t); log != strings.Repeat("brew\tinstall\t--formula\t--dry-run\thello\n", 2)+"brew\tinstall\t--formula\thello\nbrew\tlist\t--versions\t--formula\n" {
			t.Fatal(log)
		}
	})
	t.Run("dnf", func(t *testing.T) {
		f := packageFakes(t, "linux")
		f.binary(t, "dnf", "if [ \"$3\" = --assumeno ]; then\n"+fakePackageOutput(packageFixture(t, "dnf-transaction.txt"))+
			"printf 'Operation aborted.\\n' >&2; exit 1\nelif [ \"$1\" = needs-restarting ]; then exit 2; fi")
		f.binary(t, "rpm", `case "$3" in
*'%{NAME}.%{ARCH}'*) printf 'openssl.x86_64\t1:3.2.2-1.fc40\n';;
*) printf 'openssl\tx86_64\t1:3.2.2-3.fc40\tii \nfresh\tx86_64\t2.1-1.fc40\tii \n';;
esac`)
		raw := json.RawMessage(`{"action":"upgrade","all":true}`)
		card := packageReviewFor(t, f.tool, raw)
		if len(card.Changes) != 4 || !strings.Contains(card.Summary, "Download 69 k") || !strings.HasSuffix(card.Command, "-y upgrade openssl-1:3.2.2-3.fc40.x86_64") {
			t.Fatalf("card = %+v", card)
		}
		res := runPackageTest(t, f.tool, raw)
		// The fake transaction prints nothing: no third-party text, no taint.
		if !strings.Contains(res.Output, "Services needing restart: unknown") || res.Taint != "" || res.Failed {
			t.Fatalf("result = %+v", res)
		}
		log := f.calls(t)
		if strings.Count(log, "dnf\t--color=never\t--cacheonly\t--assumeno\tupgrade\n") != 2 ||
			!strings.Contains(log, "dnf\t--color=never\t--setopt=metadata_expire=-1\t--setopt=*.metadata_expire=-1\t--setopt=check_config_file_age=False\t-y\tupgrade\topenssl-1:3.2.2-3.fc40.x86_64\n") {
			t.Fatal(log)
		}
	})
}

func TestPackageDnfRestart(t *testing.T) {
	f := packageFakes(t, "linux")
	f.binary(t, "dnf", `case "$2" in
-s) printf 'sshd.service\nnginx.service\n';;
-r) printf 'Reboot is required to fully utilize these updates.\n'; exit 1;;
*) exit 2;;
esac`)
	a, err := f.tool.operation(json.RawMessage(`{"action":"plan"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := f.tool.restartReport(context.Background(), a); got != "Services needing restart: nginx.service, sshd.service. Reboot required: yes." {
		t.Fatal(got)
	}
	if log := f.calls(t); log != "dnf\tneeds-restarting\t-s\ndnf\tneeds-restarting\t-r\n" {
		t.Fatal(log)
	}
}

func TestPackageCards(t *testing.T) {
	for _, c := range []struct {
		name, fixture, args string
	}{
		{"card-upgrade.txt", "apt-single.txt", `{"action":"upgrade","packages":["nginx"]}`},
		{"card-multiple.txt", "apt-upgrade.txt", `{"action":"upgrade","all":true}`},
		{"card-remove.txt", "apt-remove.txt", `{"action":"remove","packages":["nginx"]}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := packageFakes(t, "linux")
			f.apt(t, c.fixture)
			// Keep the binary path and digest deterministic for golden cards.
			card := packageReviewFor(t, f.tool, json.RawMessage(c.args))
			cmd, err := f.tool.operation(json.RawMessage(c.args))
			if err != nil {
				t.Fatal(err)
			}
			manifest, err := f.tool.manifest(context.Background(), cmd)
			if err != nil {
				t.Fatal(err)
			}
			argv, _, err := f.tool.applyArgv(cmd, manifest)
			if err != nil {
				t.Fatal(err)
			}
			digest := packageDigest(manifest, argv)
			argv[0] = "/usr/bin/apt-get"
			if card.PlanDigest != fmtDigest(digest) {
				t.Fatalf("card binding = %q, want %x", card.PlanDigest, digest)
			}
			card.PlanDigest = fmtDigest(packageDigest(manifest, argv))
			card.Command = strings.Replace(card.Command, cmd.binary, argv[0], 1)
			got := approval.FormatCard(approval.Request{Card: card}, approval.FormatOptions{Width: 100})
			if os.Getenv("CVKE_UPDATE_PACKAGE_GOLDENS") == "1" {
				if err := os.WriteFile(filepath.Join("testdata", "package_manage", c.name), []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if want := packageFixture(t, c.name); got != want {
				t.Errorf("card differs\n%s", got)
			}
		})
	}
}

func fmtDigest(digest [32]byte) string {
	return hex.EncodeToString(digest[:])
}

// Run only inside a disposable Debian container with package lists populated.
// CVKE_PACKAGE_DEBIAN_E2E=1 go test ./tools -run '^TestPackageDebianContainer$' -v
func TestPackageDebianContainer(t *testing.T) {
	if os.Getenv("CVKE_PACKAGE_DEBIAN_E2E") != "1" {
		t.Skip("set CVKE_PACKAGE_DEBIAN_E2E inside a disposable Debian container")
	}
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Fatal("Debian container e2e needs Linux and container root")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("Debian e2e only runs in Docker")
	}
	osRelease, err := os.ReadFile("/etc/os-release")
	if err != nil || !strings.Contains(string(osRelease), "\nID=debian\n") {
		t.Fatalf("e2e requires Debian: %v", err)
	}
	tool := NewPackageManage(PackageManageConfig{OutputBytes: 1 << 20}).(*packageManageTool)
	ctx := context.Background()
	for _, raw := range []string{`{"action":"plan","packages":["hello"]}`, `{"action":"plan"}`} {
		res, err := tool.Run(ctx, json.RawMessage(raw))
		if err != nil {
			t.Fatal(err)
		}
		var m packageManifest
		if err := json.Unmarshal([]byte(res.Output), &m); err != nil {
			t.Fatalf("expected package plan, got %s (%v)", res.Output, err)
		}
		if m.Verb == "install" && !slices.ContainsFunc(m.Packages, func(p packageChange) bool { return p.Name == "hello" }) {
			t.Fatal("expected hello in the APT install plan")
		}
		t.Logf("APT %s produced %d changes.", m.Verb, len(m.Packages))
	}
	t.Run("inhibited-hello-install", func(t *testing.T) {
		inhibit, err := tool.resolve("systemd-inhibit")
		if err != nil {
			t.Fatalf("systemd-inhibit unavailable: %v", err)
		}
		probe, err := tool.command(ctx, []string{inhibit, "--what=shutdown:sleep:idle", "--mode=block", "--", "/usr/bin/true"}, 10*time.Second, 4096)
		if err != nil {
			t.Fatalf("systemd-inhibit probe failed: %v", err)
		}
		if probe.ExitCode() != 0 {
			t.Fatalf("systemd-inhibit probe exited %d: %s", probe.ExitCode(), strings.TrimSpace(string(probe.Stderr)))
		}
		raw := json.RawMessage(`{"action":"install","packages":["hello"]}`)
		card := packageReviewFor(t, tool, raw)
		if !strings.HasPrefix(card.Command, inhibit+" ") || len(card.Changes) < 2 {
			t.Fatalf("expected a real inhibited install, got %+v", card)
		}
		res, err := tool.Run(ctx, raw)
		if err != nil {
			t.Fatalf("inhibited install: %v\n%s", err, res.Output)
		}
		t.Log(res.Output)
	})
}

func TestPackageApplyFailureIsFailed(t *testing.T) {
	f := packageFakes(t, "linux")
	f.binary(t, "apt-get", "if [ \"$1\" = -s ]; then\n"+fakePackageOutput(packageFixture(t, "apt-single.txt"))+
		"else\n echo 'dpkg: error processing package nginx' >&2; exit 100\nfi")
	f.binary(t, "dpkg-query", "printf 'bash\\tyes\\nnginx\\t\\n'")
	raw := json.RawMessage(`{"action":"upgrade","packages":["nginx"]}`)
	packageReviewFor(t, f.tool, raw)
	res, err := f.tool.Run(context.Background(), raw)
	if err == nil || !res.Failed || res.FailDetail != "exit status 100" || !strings.Contains(res.Output, "dpkg: error") {
		t.Fatalf("failed apply: %+v %v", res, err)
	}
}

// A plan that expires after Run took it must not leave a snapshot behind:
// expiry is checked before the first side effect, on the dispatcher clock.
func TestPackageExpiredPlanTakesNoSnapshot(t *testing.T) {
	f := packageFakes(t, "linux")
	f.apt(t, "apt-single.txt")
	f.tool.btrfsRoot = func() bool { return true }
	snapshots := 0
	f.tool.cfg.Snapshotter = testPackageSnapshot(func(context.Context, string) (string, error) {
		snapshots++
		return "snapshot-1", nil
	})
	raw := json.RawMessage(`{"action":"upgrade","packages":["nginx"],"snapshot":true}`)
	card := packageReviewFor(t, f.tool, raw)
	// Two reads of the clock are live (binding, take); every later one is past the TTL.
	reads := 0
	clock := func() time.Time {
		reads++
		if reads > 2 {
			return time.Unix(1000+120, 0)
		}
		return time.Unix(1000, 0)
	}
	ctx := WithReviewedPlan(t.Context(), raw, card.PlanDigest, clock, time.Minute)
	if _, err := f.tool.Run(ctx, raw); !errors.Is(err, errPackageExpired) {
		t.Fatalf("expired plan = %v", err)
	}
	if snapshots != 0 || strings.Contains(f.calls(t), "\t-y\t") {
		t.Fatalf("a side effect ran after the plan expired: %d snapshots\n%s", snapshots, f.calls(t))
	}
}

func TestPackageDnf5Restart(t *testing.T) {
	f := packageFakes(t, "linux")
	// DNF5 exits 1 when it lists services.
	f.binary(t, "dnf", `case "$2" in
-s) printf 'nginx.service\n'; exit 1;;
-r) printf 'Reboot is required to fully utilize these updates.\n'; exit 1;;
esac`)
	a, err := f.tool.operation(json.RawMessage(`{"action":"plan"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := f.tool.restartReport(t.Context(), a); got != "Services needing restart: nginx.service. Reboot required: yes." {
		t.Fatal(got)
	}
	// A failed service check still runs the reboot query.
	f.binary(t, "dnf", `case "$2" in
-s) exit 2;;
-r) printf 'No core libraries or services have been updated since boot-up.\n';;
esac`)
	if got := f.tool.restartReport(t.Context(), a); got != "Services needing restart: unknown (dnf needs-restarting service check unavailable). Reboot required: no." {
		t.Fatal(got)
	}
}

// A dry run the manager refuses explains why, bounded and sanitized (M5).
func TestPackageRefusalReasons(t *testing.T) {
	f := packageFakes(t, "linux")
	f.binary(t, "apt-get", "echo \"E: Package 'mail-transport-agent' has no installation candidate\x1b[31m\" >&2\nexit 100")
	f.binary(t, "dpkg-query", "exit 0")
	_, err := f.tool.Review(t.Context(), json.RawMessage(`{"action":"install","packages":["mail-transport-agent"]}`))
	if err == nil || !strings.Contains(err.Error(), "apt-get refused the dry run; nothing was changed: E: Package 'mail-transport-agent' has no installation candidate") ||
		strings.Contains(err.Error(), "\x1b") {
		t.Fatalf("virtual package = %v", err)
	}
	held := "Reading package lists...\nThe following held packages will be changed:\n  nginx\n0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"
	f.binary(t, "apt-get", fakePackageOutput(held))
	if _, err := f.tool.Review(t.Context(), json.RawMessage(`{"action":"upgrade","packages":["nginx"]}`)); err == nil || !strings.Contains(err.Error(), "held packages") {
		t.Fatalf("held package = %v", err)
	}
	d := packageFakes(t, "linux")
	d.binary(t, "dnf", "echo 'No match for argument: nosuch' >&2\necho 'Error: Unable to find a match: nosuch' >&2\nexit 1")
	if _, err := d.tool.Review(t.Context(), json.RawMessage(`{"action":"install","packages":["nosuch"]}`)); err == nil ||
		!strings.Contains(err.Error(), "dnf refused the dry run; nothing was changed: No match for argument: nosuch / Error: Unable to find a match: nosuch") {
		t.Fatalf("dnf = %v", err)
	}
}
