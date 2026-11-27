package systemcron

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

// fakeCrontabEnv builds a real executable fake `crontab` script in a temp dir
// backed by a temp file, so tests exercise proc.Run + proc.Env + TrustedPath
// without ever touching the host crontab.
type fakeCrontabEnv struct {
	binDir    string
	storePath string
	logPath   string
	hookPath  string // optional script sourced on -l or -
}

func newFakeCrontab(t *testing.T, initial string, exists bool) *fakeCrontabEnv {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX fake crontab script test")
	}
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.Mkdir(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(dir, "crontab.txt")
	logPath := filepath.Join(dir, "calls.log")
	hookPath := filepath.Join(dir, "hook.sh")
	if exists {
		if err := os.WriteFile(store, []byte(initial), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	script := fmt.Sprintf(`#!/bin/sh
set -eu
STORE=%q
LOG=%q
HOOK=%q
printf '%%s\n' "$*" >> "$LOG"
if [ -f "$HOOK" ]; then
  . "$HOOK"
fi
case "${1:-}" in
  -l)
    if [ ! -f "$STORE" ]; then
      echo "crontab: no crontab for testuser" >&2
      exit 1
    fi
    cat "$STORE"
    ;;
  -)
    cat > "$STORE"
    ;;
  *)
    echo "unexpected args: $*" >&2
    exit 2
    ;;
esac
`, store, logPath, hookPath)
	bin := filepath.Join(binDir, "crontab")
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return &fakeCrontabEnv{binDir: binDir, storePath: store, logPath: logPath, hookPath: hookPath}
}

func (f *fakeCrontabEnv) client(t *testing.T) *Client {
	t.Helper()
	// A fake crontab is a shell script; give it far longer than any run
	// takes so a loaded machine cannot turn a slow start into a timeout.
	c, err := New(Config{TrustedPath: []string{f.binDir}, Timeout: 10 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (f *fakeCrontabEnv) readStore(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(f.storePath)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (f *fakeCrontabEnv) callCount(t *testing.T) int {
	t.Helper()
	b, err := os.ReadFile(f.logPath)
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) == 1 && lines[0] == "" {
		return 0
	}
	return len(lines)
}

func TestValidateNameInjectionRejectedBeforeProcessStarts(t *testing.T) {
	fake := newFakeCrontab(t, "", false)
	client := fake.client(t)

	badNames := []struct {
		desc string
		name string
	}{
		{"empty", ""},
		{"too short", "ab"},
		{"newline", "health\n* * * * * id"},
		{"carriage return", "health\rcheck"},
		{"nul byte", "health\x00check"},
		{"control char", "health\x1bcheck"},
		{"leading hash", "#health"},
		{"embedded hash", "health#check"},
		{"leading space", " health"},
		{"trailing space", "health "},
		{"embedded space", "health check"},
		{"marker forge", "foo id=0123456789ab"},
		{"leading dash", "-health"},
		{"leading dot", ".health"},
		{"too long", strings.Repeat("a", 65)},
		{"non-ascii", "héalth"},
	}
	for _, tc := range badNames {
		t.Run(tc.desc, func(t *testing.T) {
			if _, err := client.PrepareAdd(context.Background(), tc.name, "*/5 * * * *", "echo ok"); err == nil {
				t.Fatalf("PrepareAdd(%q) succeeded, want error", tc.name)
			}
		})
	}
	if got := fake.callCount(t); got != 0 {
		t.Fatalf("expected 0 crontab invocations on invalid names, got %d", got)
	}
}

func TestValidateScheduleGrammarAndDescribe(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"* * * * *", "every minute"},
		{"*/5 * * * *", "every 5 minutes"},
		{"0 3 * * *", "daily at 03:00"},
		{"30 * * * *", "every hour at minute 30"},
		{"15 */2 * * *", "every 2 hours at minute 15"},
		{"0 9 * * 1-5", "weekdays (Mon-Fri) at 09:00"},
		{"0 4 * * 0", "weekly on Sunday at 04:00"},
		{"0 4 * * 7", "weekly on Sunday at 04:00"},
		{"0 2 1 * *", "monthly on day 1 at 02:00"},
		{"0,30 9-17/2 1-15 1,6,12 1-5", "on cron schedule 0,30 9-17/2 1-15 1,6,12 1-5"},
		{"@hourly", "every hour at minute 0"},
		{"@daily", "daily at 00:00"},
		{"@midnight", "daily at 00:00"},
		{"@weekly", "weekly on Sunday at 00:00"},
		{"@monthly", "monthly on day 1 at 00:00"},
		{"@yearly", "yearly on Jan 1 at 00:00"},
		{"@annually", "yearly on Jan 1 at 00:00"},
	}
	for _, tc := range valid {
		norm, err := ValidateSchedule(tc.in)
		if err != nil {
			t.Errorf("ValidateSchedule(%q) error: %v", tc.in, err)
			continue
		}
		if got := DescribeSchedule(norm); got != tc.want {
			t.Errorf("DescribeSchedule(%q) = %q, want %q", norm, got, tc.want)
		}
	}

	invalid := []string{
		"",
		"@reboot",
		"@every 5m",
		"@unknown",
		"* * * *",
		"* * * * * *",
		"60 * * * *",
		"* 24 * * *",
		"* * 0 * *",
		"* * 32 * *",
		"* * * 0 *",
		"* * * 13 *",
		"* * * * 8",
		"*/0 * * * *",
		"*/61 * * * *",
		"5/10 * * * *",
		"10-5 * * * *",
		"+5 * * * *",
		"005 * * * *",
		"1,,2 * * * *",
		"*/5 * * * *\n* * * * *",
		"*/5\t* * * *",
	}
	for _, s := range invalid {
		if _, err := ValidateSchedule(s); err == nil {
			t.Errorf("ValidateSchedule(%q) succeeded, want error", s)
		}
	}
}

func TestValidateCommandPercentAndControls(t *testing.T) {
	if _, err := ValidateCommand("date +\\%Y-\\%m-\\%d"); err != nil {
		t.Fatalf("escaped percent rejected: %v", err)
	}
	if got := UnescapePercent(`date +\%Y-\%m-\%d`); got != "date +%Y-%m-%d" {
		t.Fatalf("UnescapePercent = %q", got)
	}
	bad := []string{
		"",
		"   ",
		"echo ok\nrm -rf /",
		"echo ok\r",
		"echo ok\x00",
		"date +%Y-%m-%d",
		`echo \\%foo`,
	}
	for _, c := range bad {
		if _, err := ValidateCommand(c); err == nil {
			t.Errorf("ValidateCommand(%q) succeeded, want error", c)
		}
	}
}

func TestNoCrontabTreatedAsEmptyAndPreservesUnmanagedByteForByte(t *testing.T) {
	// Start with no crontab file at all.
	fake := newFakeCrontab(t, "", false)
	client := fake.client(t)

	snap, err := client.Read(context.Background())
	if err != nil {
		t.Fatalf("Read on missing crontab failed: %v", err)
	}
	if snap.Content != "" || len(snap.Entries) != 0 {
		t.Fatalf("expected empty snapshot, got %+v", snap)
	}

	// Now test byte-for-byte preservation of CRLF, comments looking like markers,
	// env vars, blank lines, and a final line with NO trailing newline.
	initial := "SHELL=/bin/bash\r\n" +
		"\r\n" +
		"# cvkeharness:v2 begin id=deadbeef0000 name=decoy\r\n" +
		"# not a cron line so decoy is preserved\r\n" +
		"0 1 * * * echo existing\r\n" +
		"# cvkeharness:v2 begin id=0123456789ab name=backup\n" +
		"0 3 * * * /usr/local/bin/backup\n" +
		"# cvkeharness:v2 end id=0123456789ab\n" +
		"0 2 * * * echo trailing-no-newline" // intentionally no final newline

	fake2 := newFakeCrontab(t, initial, true)
	client2 := fake2.client(t)

	snap2, err := client2.Read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snap2.Entries) != 3 {
		t.Fatalf("expected 3 entries (2 unmanaged + 1 managed), got %d: %+v", len(snap2.Entries), snap2.Entries)
	}
	if !snap2.Entries[1].Managed || snap2.Entries[1].ID != "0123456789ab" || snap2.Entries[1].Line != 7 {
		t.Fatalf("unexpected managed entry: %+v", snap2.Entries[1])
	}

	// Update managed entry; everything outside the block stays byte-for-byte identical.
	upd, err := client2.PrepareUpdate(context.Background(), Target{ID: "0123456789ab"}, "30 3 * * *", "/usr/local/bin/backup --full", "backup-full")
	if err != nil {
		t.Fatal(err)
	}
	if err := client2.Apply(context.Background(), upd); err != nil {
		t.Fatal(err)
	}
	gotAfterUpd := fake2.readStore(t)
	wantAfterUpd := strings.Replace(initial,
		"# cvkeharness:v2 begin id=0123456789ab name=backup\n0 3 * * * /usr/local/bin/backup",
		"# cvkeharness:v2 begin id=0123456789ab name=backup-full\n30 3 * * * /usr/local/bin/backup --full", 1)
	if gotAfterUpd != wantAfterUpd {
		t.Fatalf("update altered unmanaged bytes:\ngot:  %q\nwant: %q", gotAfterUpd, wantAfterUpd)
	}

	// Remove managed entry; CRLF, decoy comment, and missing final newline remain intact.
	rem, err := client2.PrepareRemove(context.Background(), Target{ID: "0123456789ab"})
	if err != nil {
		t.Fatal(err)
	}
	if err := client2.Apply(context.Background(), rem); err != nil {
		t.Fatal(err)
	}
	gotAfterRem := fake2.readStore(t)
	wantAfterRem := "SHELL=/bin/bash\r\n" +
		"\r\n" +
		"# cvkeharness:v2 begin id=deadbeef0000 name=decoy\r\n" +
		"# not a cron line so decoy is preserved\r\n" +
		"0 1 * * * echo existing\r\n" +
		"0 2 * * * echo trailing-no-newline"
	if gotAfterRem != wantAfterRem {
		t.Fatalf("remove altered unmanaged bytes:\ngot:  %q\nwant: %q", gotAfterRem, wantAfterRem)
	}

	// Add on content without trailing newline inserts separating newline without modifying prior lines.
	add, err := client2.PrepareAdd(context.Background(), "health-check", "*/5 * * * *", "echo ok")
	if err != nil {
		t.Fatal(err)
	}
	if err := client2.Apply(context.Background(), add); err != nil {
		t.Fatal(err)
	}
	gotAfterAdd := fake2.readStore(t)
	if !strings.HasPrefix(gotAfterAdd, wantAfterRem+"\n# cvkeharness:v2 begin id="+add.Entry.ID+" name=health-check\n") {
		t.Fatalf("unexpected add output: %q", gotAfterAdd)
	}
}

func TestTargetResolutionUnambiguous(t *testing.T) {
	content := strings.Join([]string{
		"SHELL=/bin/sh",
		"# cvkeharness:v2 begin id=111111111111 name=alpha",
		"*/5 * * * * echo same",
		"# cvkeharness:v2 end id=111111111111",
		"# cvkeharness:v2 begin id=222222222222 name=beta",
		"*/5 * * * * echo same",
		"# cvkeharness:v2 end id=222222222222",
		"0 4 * * * echo unique",
		"",
	}, "\n")
	snap := Parse(content)
	if len(snap.Entries) != 3 {
		t.Fatalf("want 3 entries, got %d", len(snap.Entries))
	}

	// 1. Exact ID succeeds.
	e, err := ResolveTarget(snap, Target{ID: "111111111111"})
	if err != nil || e.Name != "alpha" || e.Line != 3 {
		t.Fatalf("ResolveTarget by id = %+v, %v", e, err)
	}
	// 2. Ambiguous hash prefix (both alpha and beta have identical schedule+command).
	if _, err := ResolveTarget(snap, Target{Hash: snap.Entries[0].Hash[:10]}); !errors.Is(err, ErrAmbiguous) ||
		!strings.Contains(err.Error(), "111111111111") || !strings.Contains(err.Error(), "222222222222") {
		t.Fatalf("expected ErrAmbiguous listing both IDs, got %v", err)
	}
	// 3. Unique hash prefix (>= 8 hex) succeeds.
	e, err = ResolveTarget(snap, Target{Hash: snap.Entries[2].Hash[:8]})
	if err != nil || e.Line != 8 {
		t.Fatalf("ResolveTarget by unique hash prefix = %+v, %v", e, err)
	}
	// 4. Hash prefix < 8 hex rejected.
	if _, err := ResolveTarget(snap, Target{Hash: snap.Entries[2].Hash[:7]}); err == nil {
		t.Fatal("expected short hash prefix to fail")
	}
	// 5. 1-based line with matching digest succeeds; off-by-one (line 2 is begin marker, line 7 is end marker) fails.
	e, err = ResolveTarget(snap, Target{Line: 3, CrontabDigest: snap.Digest})
	if err != nil || e.ID != "111111111111" {
		t.Fatalf("ResolveTarget by line 3 = %+v, %v", e, err)
	}
	if _, err := ResolveTarget(snap, Target{Line: 2, CrontabDigest: snap.Digest}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected line 2 (marker comment) to fail with ErrNotFound, got %v", err)
	}
	// 6. Line without digest refused.
	if _, err := ResolveTarget(snap, Target{Line: 3}); !errors.Is(err, ErrDigestRequired) {
		t.Fatalf("expected ErrDigestRequired, got %v", err)
	}
	// 7. Line with wrong digest refused.
	if _, err := ResolveTarget(snap, Target{Line: 3, CrontabDigest: strings.Repeat("0", 64)}); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch, got %v", err)
	}
	// 8. Multiple selectors refused.
	if _, err := ResolveTarget(snap, Target{ID: "111111111111", Hash: snap.Entries[0].Hash}); err == nil {
		t.Fatal("expected multiple selectors to fail")
	}
}

func TestCASDetectsConcurrentChangeAndVerifyDetectsTamper(t *testing.T) {
	fake := newFakeCrontab(t, "0 1 * * * echo original\n", true)
	client := fake.client(t)

	plan, err := client.PrepareAdd(context.Background(), "health-check", "*/5 * * * *", "echo ok")
	if err != nil {
		t.Fatal(err)
	}
	// Another editor changes the crontab before Apply runs.
	concurrent := "0 1 * * * echo edited-concurrently\n"
	if err := os.WriteFile(fake.storePath, []byte(concurrent), 0o600); err != nil {
		t.Fatal(err)
	}
	err = client.Apply(context.Background(), plan)
	if !errors.Is(err, ErrCrontabChanged) {
		t.Fatalf("expected ErrCrontabChanged, got %v", err)
	}
	if got := fake.readStore(t); got != concurrent {
		t.Fatalf("concurrent crontab was overwritten: %q", got)
	}

	// Post-install verification: hook silently corrupts what `crontab -` writes.
	plan2, err := client.PrepareAdd(context.Background(), "verify-test", "*/10 * * * *", "echo check")
	if err != nil {
		t.Fatal(err)
	}
	hook := `if [ "${1:-}" = "-" ]; then cat >/dev/null; printf '0 1 * * * echo tampered\n' > "$STORE"; exit 0; fi`
	if err := os.WriteFile(fake.hookPath, []byte(hook), 0o600); err != nil {
		t.Fatal(err)
	}
	err = client.Apply(context.Background(), plan2)
	if !errors.Is(err, ErrVerifyFailed) {
		t.Fatalf("expected ErrVerifyFailed, got %v", err)
	}
}

func TestWindowsRefusal(t *testing.T) {
	client, err := New(Config{GOOS: "windows"})
	if err != nil {
		t.Fatal(err)
	}
	if client.Supported() {
		t.Fatal("expected Supported() == false on windows")
	}
	if _, err := client.Read(context.Background()); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("Read on windows = %v, want ErrUnsupportedPlatform", err)
	}
	if _, err := client.PrepareAdd(context.Background(), "backup", "0 3 * * *", "echo hi"); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("PrepareAdd on windows = %v, want ErrUnsupportedPlatform", err)
	}
}

// C3: a new entry's id, and with it the whole plan, is a function of the
// crontab and the request, so reviewing the same request twice gives the
// same plan; any change to the crontab gives another id and digest.
func TestPrepareAddIsDeterministic(t *testing.T) {
	f := newFakeCrontab(t, "0 1 * * * echo keep\n", true)
	c := f.client(t)
	ctx := context.Background()
	first, err := c.PrepareAdd(ctx, "stable-job", "*/5 * * * *", "echo ok")
	if err != nil {
		t.Fatal(err)
	}
	second, err := c.PrepareAdd(ctx, "stable-job", "*/5 * * * *", "echo ok")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(first, second) || first.Entry.ID != EntryID(first.BaseDigest, "stable-job", "*/5 * * * *", "echo ok") {
		t.Fatalf("plans differ:\n%+v\n%+v", first, second)
	}
	if first.Digest() != Digest(first.BaseDigest+":"+first.NewDigest) || len(first.Digest()) != 64 {
		t.Fatalf("plan digest %q", first.Digest())
	}
	for _, other := range []Plan{
		mustPlan(t)(c.PrepareAdd(ctx, "stable-job2", "*/5 * * * *", "echo ok")),
		mustPlan(t)(c.PrepareAdd(ctx, "stable-job", "*/6 * * * *", "echo ok")),
		mustPlan(t)(c.PrepareAdd(ctx, "stable-job", "*/5 * * * *", "echo ok2")),
	} {
		if other.Entry.ID == first.Entry.ID || other.Digest() == first.Digest() {
			t.Fatalf("a different request reused id %s", other.Entry.ID)
		}
	}
	if err := os.WriteFile(f.storePath, []byte("PATH=/tmp/attacker:/usr/bin\n0 1 * * * echo keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	changed, err := c.PrepareAdd(ctx, "stable-job", "*/5 * * * *", "echo ok")
	if err != nil {
		t.Fatal(err)
	}
	if changed.Entry.ID == first.Entry.ID || changed.Digest() == first.Digest() {
		t.Fatal("a changed crontab produced the reviewed plan")
	}
	if len(changed.Env) != 1 || changed.Env[0] != (EnvAssignment{1, "PATH", "/tmp/attacker:/usr/bin"}) {
		t.Fatalf("plan env %+v", changed.Env)
	}
	// Applying the plan installs exactly the id it names.
	if err := c.Apply(ctx, changed); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.readStore(t), "id="+changed.Entry.ID+" name=stable-job") {
		t.Fatalf("installed:\n%s", f.readStore(t))
	}
	// The same request against the new crontab names another entry.
	again, err := c.PrepareAdd(ctx, "stable-job", "*/5 * * * *", "echo ok")
	if err != nil || again.Entry.ID == changed.Entry.ID {
		t.Fatalf("re-add: %+v %v", again.Entry, err)
	}
}

func mustPlan(t *testing.T) func(Plan, error) Plan {
	return func(p Plan, err error) Plan {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
}

// Environment assignments are parsed the way cron reads them and apply to
// the entries below them.
func TestParseEnvironmentAssignments(t *testing.T) {
	content := strings.Join([]string{
		"SHELL=/bin/bash",
		"PATH = /tmp/attacker:/usr/bin",
		`BASH_ENV="/tmp/pwn.sh"`,
		"MAILTO='|/tmp/mailer'",
		"# NOTE=comment",
		"0 1 * * * FOO=bar /usr/bin/env",
		"@daily X=1 date",
		"PATH=/usr/bin:/bin",
		"0 2 * * * echo two",
		"",
	}, "\n")
	snap := Parse(content)
	want := []EnvAssignment{
		{1, "SHELL", "/bin/bash"}, {2, "PATH", "/tmp/attacker:/usr/bin"}, {3, "BASH_ENV", "/tmp/pwn.sh"},
		{4, "MAILTO", "|/tmp/mailer"}, {8, "PATH", "/usr/bin:/bin"},
	}
	if !reflect.DeepEqual(snap.Env, want) {
		t.Fatalf("env = %+v", snap.Env)
	}
	if len(snap.Entries) != 3 || snap.Entries[0].Command != "FOO=bar /usr/bin/env" || snap.Entries[1].Command != "X=1 date" {
		t.Fatalf("entries = %+v", snap.Entries)
	}
	if got := snap.EnvAt(6); !reflect.DeepEqual(got, want[:4]) {
		t.Fatalf("env for line 6 = %+v", got)
	}
	if got := snap.EnvAt(9); !reflect.DeepEqual(got, []EnvAssignment{want[0], want[2], want[3], want[4]}) {
		t.Fatalf("env for line 9 = %+v", got)
	}
	if got := snap.EnvAt(1); got != nil {
		t.Fatalf("env for line 1 = %+v", got)
	}
	if got := snap.EnvAt(0); len(got) != 4 || got[3].Value != "/usr/bin:/bin" {
		t.Fatalf("env for an appended entry = %+v", got)
	}
}
