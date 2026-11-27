// Package systemcron manages the invoking user's OS crontab via fixed-argv
// crontab -l / crontab - under internal/proc (never a shell, never crontab -e,
// never another user). Managed entries use paired v2 markers:
//
//	# cvkeharness:v2 begin id=<12-hex> name=<name>
//	<schedule> <command>
//	# cvkeharness:v2 end id=<12-hex>
//
// Content outside valid managed blocks is preserved byte-for-byte. Every write
// uses SHA-256 CAS against crontab -l before install and verifies afterward.
//
// A Plan is a pure function of the crontab it was prepared against and the
// request: the id of a new entry is derived from the base digest, name,
// schedule and command, so preparing the same request against the same
// crontab always yields the same plan (and Plan.Digest), and a plan prepared
// against any other crontab differs.
package systemcron

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/internal/proc"
)

const (
	beginPrefix = "# cvkeharness:v2 begin id="
	endPrefix   = "# cvkeharness:v2 end id="
)

var (
	ErrUnsupportedPlatform = errors.New("systemcron: user crontab is not supported on Windows")
	ErrCrontabChanged      = errors.New("the crontab changed after review; installation refused without merging; review again")
	ErrVerifyFailed        = errors.New("systemcron: post-install verification failed")
	ErrNotFound            = errors.New("systemcron: no matching crontab entry")
	ErrAmbiguous           = errors.New("systemcron: target matched multiple crontab entries")
	ErrDigestRequired      = errors.New("systemcron: targeting by line requires crontab_digest")
	ErrDigestMismatch      = errors.New("systemcron: crontab digest mismatch; re-read before targeting by line")

	nameRe   = regexp.MustCompile(`\A[A-Za-z0-9][A-Za-z0-9._-]{2,63}\z`)
	idRe     = regexp.MustCompile(`\A[0-9a-f]{12}\z`)
	hashRe   = regexp.MustCompile(`\A[0-9a-f]{8,64}\z`)
	digestRe = regexp.MustCompile(`\A[0-9a-f]{64}\z`)
	bounds   = [5][2]int{{0, 59}, {0, 23}, {1, 31}, {1, 12}, {0, 7}}
	macros   = map[string]string{
		"@yearly": "yearly on Jan 1 at 00:00", "@annually": "yearly on Jan 1 at 00:00",
		"@monthly": "monthly on day 1 at 00:00", "@weekly": "weekly on Sunday at 00:00",
		"@daily": "daily at 00:00", "@midnight": "daily at 00:00", "@hourly": "every hour at minute 0",
	}
	weekdays = [...]string{"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"}
)

// Config configures a Client (zero value uses runtime.GOOS and proc.TrustedPath).
type Config struct {
	TrustedPath []string
	// StateDir holds the shared writer lock. Set it for harness installations.
	StateDir string
	Binary   string
	Env      proc.EnvOptions
	Timeout  time.Duration
	MaxBytes int
	GOOS     string
}

// Client reads and mutates the invoking user's crontab.
type Client struct {
	trustedPath []string
	stateDir    string
	binary      string
	envOpts     proc.EnvOptions
	timeout     time.Duration
	maxBytes    int
	goos        string
}

// Entry is one active cron entry parsed from a crontab.
type Entry struct {
	ID       string `json:"id,omitempty"`
	Name     string `json:"name,omitempty"`
	Line     int    `json:"line"`
	Schedule string `json:"schedule"`
	Command  string `json:"command"`
	Raw      string `json:"raw"`
	Managed  bool   `json:"managed"`
	Hash     string `json:"hash"`
}

// UnmanagedLine is a line outside any managed block.
type UnmanagedLine struct {
	Line int    `json:"line"`
	Text string `json:"text"`
}

// EnvAssignment is a NAME=VALUE line of a crontab. cron applies it to every
// entry below it (a later assignment of the same name replaces it).
type EnvAssignment struct {
	Line  int    `json:"line"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Snapshot is a parsed point-in-time crontab and its exact SHA-256 digest.
type Snapshot struct {
	Content, Digest string
	Entries         []Entry
	UnmanagedLines  []UnmanagedLine
	// Env lists the environment assignments in file order.
	Env []EnvAssignment
}

// EnvAt returns the assignments in effect for an entry on 1-based line
// (those above it, the last one of each name), in file order. line <= 0
// means an entry appended at the end of the crontab.
func (s Snapshot) EnvAt(line int) []EnvAssignment {
	last := map[string]int{}
	for i, a := range s.Env {
		if line <= 0 || a.Line < line {
			last[a.Name] = i
		}
	}
	var out []EnvAssignment
	for i, a := range s.Env {
		if j, ok := last[a.Name]; ok && j == i {
			out = append(out, a)
		}
	}
	return out
}

// Target selects one entry by exactly one of ID, Hash, or 1-based Line (+ CrontabDigest).
type Target struct {
	ID, Hash, CrontabDigest string
	Line                    int
}

// Plan is a prepared crontab mutation ready for review and CAS Apply.
type Plan struct {
	Action, BaseDigest, NewDigest, OldContent, NewContent string
	Entry, Previous                                       Entry
	// Env is the crontab environment in effect for the entry (added,
	// updated or removed): the assignments above it.
	Env []EnvAssignment
}

// Digest binds the plan to the exact crontab it was prepared against and
// the exact crontab it installs: sha256(BaseDigest + ":" + NewDigest).
func (p Plan) Digest() string { return Digest(p.BaseDigest + ":" + p.NewDigest) }

// EntryID derives the id of a new managed entry from the crontab it is
// added to and the request, so the same request against the same crontab
// always names the same entry.
func EntryID(baseDigest, name, schedule, command string) string {
	return Digest("cvkeharness-cron-id/v1\x00" + baseDigest + "\x00" + name + "\x00" + schedule + "\x00" + command)[:12]
}

// SupportedOS reports whether OS user crontab is supported on goos.
func SupportedOS(goos string) bool { return goos != "windows" }

// New creates a Client after validating cfg.
func New(cfg Config) (*Client, error) {
	for _, dir := range cfg.TrustedPath {
		if !filepath.IsAbs(dir) {
			return nil, fmt.Errorf("systemcron: trusted path %q must be absolute", dir)
		}
	}
	if cfg.Binary != "" && (!filepath.IsAbs(cfg.Binary) || filepath.Clean(cfg.Binary) != cfg.Binary) {
		return nil, fmt.Errorf("systemcron: binary %q must be a clean absolute path", cfg.Binary)
	}
	return &Client{
		trustedPath: append([]string(nil), cfg.TrustedPath...), stateDir: cfg.StateDir, binary: cfg.Binary, envOpts: cfg.Env,
		timeout: cmp.Or(cfg.Timeout, 10*time.Second), maxBytes: cmp.Or(cfg.MaxBytes, 1<<20),
		goos: cmp.Or(strings.TrimSpace(cfg.GOOS), runtime.GOOS),
	}, nil
}

// Supported reports whether this client's target OS supports user crontabs.
func (c *Client) Supported() bool { return SupportedOS(c.goos) }

// Read fetches the current user's crontab via crontab -l and parses it.
func (c *Client) Read(ctx context.Context) (Snapshot, error) {
	if !c.Supported() {
		return Snapshot{}, ErrUnsupportedPlatform
	}
	raw, err := c.readRaw(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	return Parse(raw), nil
}

// PrepareAdd validates inputs and prepares a plan adding a new managed entry.
func (c *Client) PrepareAdd(ctx context.Context, name, schedule, command string) (Plan, error) {
	if err := ValidateName(name); err != nil {
		return Plan{}, err
	}
	sched, cmd, err := validateSchedCmd(schedule, command)
	if err != nil {
		return Plan{}, err
	}
	snap, err := c.Read(ctx)
	if err != nil {
		return Plan{}, err
	}
	id := EntryID(snap.Digest, name, sched, cmd)
	for _, e := range snap.Entries {
		if e.Managed && e.ID == id {
			return Plan{}, fmt.Errorf("systemcron: entry id %s is already in the crontab", id)
		}
	}
	lines := splitRawLines(snap.Content)
	if len(lines) > 0 && lines[len(lines)-1].eol == "" {
		lines[len(lines)-1].eol = "\n"
	}
	rawCmd := sched + " " + cmd
	lines = append(lines, rawLine{beginPrefix + id + " name=" + name, "\n"}, rawLine{rawCmd, "\n"}, rawLine{endPrefix + id, "\n"})
	next := joinRawLines(lines)
	entry := Entry{ID: id, Name: name, Line: len(lines) - 1, Schedule: sched, Command: cmd, Raw: rawCmd, Managed: true, Hash: CanonicalHash(sched, cmd)}
	return Plan{"add", snap.Digest, Digest(next), snap.Content, next, entry, Entry{}, snap.EnvAt(0)}, nil
}

// PrepareUpdate validates inputs and prepares a plan updating one targeted entry.
func (c *Client) PrepareUpdate(ctx context.Context, target Target, schedule, command, name string) (Plan, error) {
	if err := ValidateTarget(target); err != nil {
		return Plan{}, err
	}
	sched, cmd, err := validateSchedCmd(schedule, command)
	if err != nil {
		return Plan{}, err
	}
	if name != "" {
		if err := ValidateName(name); err != nil {
			return Plan{}, err
		}
	}
	snap, prev, err := c.readTarget(ctx, target)
	if err != nil {
		return Plan{}, err
	}
	if name != "" && !prev.Managed {
		return Plan{}, errors.New("systemcron: cannot set name when updating an unmanaged crontab entry")
	}
	lines := splitRawLines(snap.Content)
	rawCmd := sched + " " + cmd
	lines[prev.Line-1].text = rawCmd
	upd := prev
	upd.Schedule, upd.Command, upd.Raw, upd.Hash = sched, cmd, rawCmd, CanonicalHash(sched, cmd)
	if prev.Managed && name != "" {
		lines[prev.Line-2].text, upd.Name = beginPrefix+prev.ID+" name="+name, name
	}
	next := joinRawLines(lines)
	return Plan{"update", snap.Digest, Digest(next), snap.Content, next, upd, prev, snap.EnvAt(prev.Line)}, nil
}

// PrepareRemove validates target and prepares a plan deleting one entry.
func (c *Client) PrepareRemove(ctx context.Context, target Target) (Plan, error) {
	if err := ValidateTarget(target); err != nil {
		return Plan{}, err
	}
	snap, prev, err := c.readTarget(ctx, target)
	if err != nil {
		return Plan{}, err
	}
	lines := splitRawLines(snap.Content)
	start, end := prev.Line-1, prev.Line
	if prev.Managed {
		start, end = prev.Line-2, prev.Line+1
	}
	next := joinRawLines(append(append([]rawLine(nil), lines[:start]...), lines[end:]...))
	return Plan{"remove", snap.Digest, Digest(next), snap.Content, next, Entry{}, prev, snap.EnvAt(prev.Line)}, nil
}

func (c *Client) readTarget(ctx context.Context, target Target) (Snapshot, Entry, error) {
	snap, err := c.Read(ctx)
	if err != nil {
		return Snapshot{}, Entry{}, err
	}
	entry, err := ResolveTarget(snap, target)
	return snap, entry, err
}

// Apply verifies plan.BaseDigest via crontab -l before installing via crontab -,
// then re-reads crontab -l to verify plan.NewDigest. Harness writers sharing
// a state directory hold its lock across all three steps. External editors
// can still write between the final pre-install read and installation.
func (c *Client) Apply(ctx context.Context, plan Plan) error {
	if !c.Supported() {
		return ErrUnsupportedPlatform
	}
	if !digestRe.MatchString(plan.BaseDigest) || !digestRe.MatchString(plan.NewDigest) {
		return errors.New("systemcron: invalid plan digests")
	}
	if c.stateDir != "" {
		lockCtx, cancel := context.WithTimeout(ctx, c.timeout)
		unlock, err := lockWriter(lockCtx, c.stateDir)
		cancel()
		if err != nil {
			return fmt.Errorf("lock crontab writer: %w", err)
		}
		defer unlock()
	}
	current, err := c.readRaw(ctx)
	if err != nil {
		return err
	}
	if Digest(current) != plan.BaseDigest {
		return ErrCrontabChanged
	}
	res, err := c.runCrontab(ctx, plan.NewContent, "-")
	if err != nil {
		return err
	}
	if res.ExitCode() != 0 {
		return fmt.Errorf("systemcron: crontab install exited %d: %s", res.ExitCode(), strings.TrimSpace(string(res.Stderr)))
	}
	after, err := c.readRaw(ctx)
	if err != nil {
		return fmt.Errorf("%w: could not re-read crontab after install: %v", ErrVerifyFailed, err)
	}
	if got := Digest(after); got != plan.NewDigest {
		return fmt.Errorf("%w: installed digest %s does not match intended %s", ErrVerifyFailed, got[:12], plan.NewDigest[:12])
	}
	return nil
}

func (c *Client) resolveCrontab() (string, error) {
	if c.binary != "" {
		r, err := proc.Resolve(c.binary)
		return r.RealPath, err
	}
	if len(c.trustedPath) > 0 {
		for _, dir := range c.trustedPath {
			if r, err := proc.Resolve(filepath.Join(dir, "crontab")); err == nil {
				return r.RealPath, nil
			}
		}
		return "", errors.New("systemcron: crontab not found in trusted path")
	}
	r, err := proc.Resolve("crontab")
	if err != nil {
		return "", fmt.Errorf("systemcron: crontab not found in trusted PATH: %w", err)
	}
	if !r.SystemOwned {
		return "", fmt.Errorf("systemcron: %s is not system-owned", r.RealPath)
	}
	return r.RealPath, nil
}

func (c *Client) runCrontab(ctx context.Context, stdin string, args ...string) (*proc.Result, error) {
	bin, err := c.resolveCrontab()
	if err != nil {
		return nil, err
	}
	env, err := proc.Env(proc.TierB, c.envOpts)
	if err != nil {
		return nil, fmt.Errorf("systemcron: child environment: %w", err)
	}
	defer func() { _ = env.Cleanup() }()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = env.Vars
	opts := proc.Options{Tier: proc.TierB, Timeout: c.timeout, StdoutCap: c.maxBytes, StderrCap: 64 << 10}
	if len(args) == 1 && args[0] == "-" {
		opts.Stdin = strings.NewReader(stdin)
	}
	res, err := proc.Run(ctx, opts, cmd)
	switch {
	case err != nil:
		return nil, fmt.Errorf("systemcron: run crontab: %w", err)
	case res.TimedOut:
		return nil, fmt.Errorf("systemcron: crontab timed out after %s", c.timeout)
	case res.Canceled:
		return nil, ctx.Err()
	case len(res.Stages) > 0 && res.Stages[0].Err != nil:
		return nil, fmt.Errorf("systemcron: crontab failed: %w", res.Stages[0].Err)
	}
	return res, nil
}

func (c *Client) readRaw(ctx context.Context) (string, error) {
	res, err := c.runCrontab(ctx, "", "-l")
	if err != nil {
		return "", err
	}
	if res.ExitCode() != 0 {
		if msg := strings.TrimSpace(string(res.Stderr)); strings.Contains(strings.ToLower(msg), "no crontab") {
			return "", nil
		} else {
			return "", fmt.Errorf("systemcron: crontab -l exited %d: %s", res.ExitCode(), msg)
		}
	}
	if res.StdoutTruncated {
		return "", fmt.Errorf("systemcron: crontab exceeds %d byte limit", c.maxBytes)
	}
	return string(res.Stdout), nil
}

// Digest returns the lowercase 64-hex SHA-256 of content.
func Digest(content string) string {
	s := sha256.Sum256([]byte(content))
	return hex.EncodeToString(s[:])
}

// CanonicalHash returns the 64-hex SHA-256 of "<schedule> <command>".
func CanonicalHash(schedule, command string) string {
	return Digest(strings.TrimSpace(schedule) + " " + strings.TrimSpace(command))
}

// ValidateName enforces a 3–64 char ASCII identifier ([A-Za-z0-9][A-Za-z0-9._-]*).
func ValidateName(name string) error {
	if !nameRe.MatchString(name) {
		return errors.New("cron entry name must be 3 to 64 ASCII characters starting with a letter or digit (allowed: A-Z, a-z, 0-9, '.', '_', '-')")
	}
	return nil
}

// ValidateSchedule validates a 5-field cron schedule or recurring @-macro (@reboot refused).
func ValidateSchedule(schedule string) (string, error) {
	if err := checkNoControls(schedule, "cron schedule"); err != nil {
		return "", err
	}
	return parseSchedule(strings.TrimSpace(schedule), false)
}

func parseSchedule(trimmed string, allowReboot bool) (string, error) {
	if trimmed == "" {
		return "", errors.New("cron schedule is required")
	}
	if strings.HasPrefix(trimmed, "@") {
		lower := strings.ToLower(trimmed)
		if lower == "@reboot" && !allowReboot {
			return "", errors.New("cron schedule @reboot is not supported in v2.0")
		}
		if _, ok := macros[lower]; !ok && lower != "@reboot" {
			return "", fmt.Errorf("unsupported cron macro %q", trimmed)
		}
		return lower, nil
	}
	fields := strings.Fields(trimmed)
	if len(fields) != 5 {
		return "", errors.New("cron schedule must have exactly 5 fields or a supported @-macro")
	}
	for i, f := range fields {
		if !validCronField(f, bounds[i][0], bounds[i][1]) {
			return "", fmt.Errorf("invalid cron schedule field %d (%q)", i+1, f)
		}
	}
	return strings.Join(fields, " "), nil
}

// ValidateCommand checks single-line UTF-8 text with no controls and no unescaped '%'.
func ValidateCommand(command string) (string, error) {
	if err := checkNoControls(command, "cron command"); err != nil {
		return "", err
	}
	trimmed := strings.TrimSpace(command)
	if trimmed == "" {
		return "", errors.New("cron command is required")
	}
	for i, bs := 0, 0; i < len(trimmed); i++ {
		if trimmed[i] == '\\' {
			bs++
		} else if trimmed[i] == '%' && bs%2 == 0 {
			return "", errors.New("cron command contains an unescaped '%'; in crontab '%' starts a newline/stdin payload — escape it as '\\%' or remove it")
		} else {
			bs = 0
		}
	}
	return trimmed, nil
}

// UnescapePercent converts cron-escaped "\%" to "%" for shell classification.
func UnescapePercent(command string) string { return strings.ReplaceAll(command, `\%`, "%") }

func validateSchedCmd(schedule, command string) (string, string, error) {
	s, err := ValidateSchedule(schedule)
	if err != nil {
		return "", "", err
	}
	c, err := ValidateCommand(command)
	return s, c, err
}

// ValidateTarget checks that target specifies exactly one valid selector.
func ValidateTarget(t Target) error {
	n := 0
	for _, set := range []bool{t.ID != "", t.Hash != "", t.Line != 0} {
		if set {
			n++
		}
	}
	if n != 1 {
		return errors.New("specify exactly one target selector: id, hash, or line")
	}
	switch {
	case t.ID != "" && !idRe.MatchString(t.ID):
		return errors.New("target id must be a 12-character lowercase hex ID")
	case t.Hash != "" && !hashRe.MatchString(t.Hash):
		return errors.New("target hash must be 8 to 64 lowercase hex characters")
	case t.Line < 0:
		return errors.New("target line must be a 1-based line number (>= 1)")
	case t.Line > 0 && t.CrontabDigest == "":
		return ErrDigestRequired
	case t.Line > 0 && !digestRe.MatchString(t.CrontabDigest):
		return errors.New("crontab_digest must be a 64-character lowercase hex SHA-256")
	}
	return nil
}

// Parse extracts managed and unmanaged entries and preserves unmanaged lines.
func Parse(content string) Snapshot {
	snap, lines := Snapshot{Content: content, Digest: Digest(content)}, splitRawLines(content)
	for i := 0; i < len(lines); i++ {
		if rest, ok := strings.CutPrefix(lines[i].text, beginPrefix); ok && i+2 < len(lines) {
			if id, name, has := strings.Cut(rest, " name="); has && idRe.MatchString(id) && nameRe.MatchString(name) && lines[i+2].text == endPrefix+id {
				if sched, cmd, valid := parseCronLine(lines[i+1].text, false); valid {
					snap.Entries = append(snap.Entries, Entry{id, name, i + 2, sched, cmd, lines[i+1].text, true, CanonicalHash(sched, cmd)})
					i += 2
					continue
				}
			}
		}
		snap.UnmanagedLines = append(snap.UnmanagedLines, UnmanagedLine{i + 1, lines[i].text})
		if name, value, ok := parseEnvLine(lines[i].text); ok {
			snap.Env = append(snap.Env, EnvAssignment{i + 1, name, value})
			continue
		}
		if sched, cmd, ok := parseCronLine(lines[i].text, true); ok {
			snap.Entries = append(snap.Entries, Entry{"", "", i + 1, sched, cmd, lines[i].text, false, CanonicalHash(sched, cmd)})
		}
	}
	return snap
}

// ResolveTarget finds the single entry matching target or refuses listing candidates.
func ResolveTarget(snap Snapshot, target Target) (Entry, error) {
	if err := ValidateTarget(target); err != nil {
		return Entry{}, err
	}
	if target.Line > 0 && target.CrontabDigest != snap.Digest {
		return Entry{}, ErrDigestMismatch
	}
	var matches []Entry
	for _, e := range snap.Entries {
		if (target.ID != "" && e.Managed && e.ID == target.ID) ||
			(target.Hash != "" && strings.HasPrefix(e.Hash, target.Hash)) ||
			(target.Line > 0 && e.Line == target.Line) {
			matches = append(matches, e)
		}
	}
	if len(matches) == 0 {
		return Entry{}, fmt.Errorf("%w (available: %s)", ErrNotFound, formatCandidates(snap.Entries))
	}
	if len(matches) > 1 {
		return Entry{}, fmt.Errorf("%w: %s", ErrAmbiguous, formatCandidates(matches))
	}
	return matches[0], nil
}

// DescribeSchedule renders a cron schedule in plain words.
func DescribeSchedule(schedule string) string {
	trimmed := strings.TrimSpace(schedule)
	if desc, ok := macros[strings.ToLower(trimmed)]; ok {
		return desc
	}
	f := strings.Fields(trimmed)
	if len(f) != 5 {
		return "on cron schedule " + trimmed
	}
	m, h, dom, mon, dow := f[0], f[1], f[2], f[3], f[4]
	mv, okM := parseUint(m)
	hv, okH := parseUint(h)
	switch {
	case m == "*" && h == "*" && dom == "*" && mon == "*" && dow == "*":
		return "every minute"
	case strings.HasPrefix(m, "*/") && h == "*" && dom == "*" && mon == "*" && dow == "*":
		if n, ok := parseUint(m[2:]); ok && n > 1 {
			return fmt.Sprintf("every %d minutes", n)
		} else if ok {
			return "every minute"
		}
	case okM && h == "*" && dom == "*" && mon == "*" && dow == "*":
		return fmt.Sprintf("every hour at minute %02d", mv)
	case okM && strings.HasPrefix(h, "*/") && dom == "*" && mon == "*" && dow == "*":
		if n, ok := parseUint(h[2:]); ok && n > 1 {
			return fmt.Sprintf("every %d hours at minute %02d", n, mv)
		} else if ok {
			return fmt.Sprintf("every hour at minute %02d", mv)
		}
	case okM && okH && dom == "*" && mon == "*" && dow == "*":
		return fmt.Sprintf("daily at %02d:%02d", hv, mv)
	case okM && okH && dom == "*" && mon == "*" && dow == "1-5":
		return fmt.Sprintf("weekdays (Mon-Fri) at %02d:%02d", hv, mv)
	case okM && okH && dom == "*" && mon == "*":
		if d, ok := parseUint(dow); ok && d <= 7 {
			return fmt.Sprintf("weekly on %s at %02d:%02d", weekdays[d], hv, mv)
		}
	case okM && okH && mon == "*" && dow == "*":
		if d, ok := parseUint(dom); ok {
			return fmt.Sprintf("monthly on day %d at %02d:%02d", d, hv, mv)
		}
	}
	return "on cron schedule " + trimmed
}

type rawLine struct{ text, eol string }

func splitRawLines(content string) []rawLine {
	var out []rawLine
	for len(content) > 0 {
		idx := strings.IndexByte(content, '\n')
		if idx < 0 {
			return append(out, rawLine{text: content})
		}
		eol, end := "\n", idx
		if idx > 0 && content[idx-1] == '\r' {
			eol, end = "\r\n", idx-1
		}
		out, content = append(out, rawLine{content[:end], eol}), content[idx+1:]
	}
	return out
}

func joinRawLines(lines []rawLine) string {
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(l.text)
		b.WriteString(l.eol)
	}
	return b.String()
}

// parseEnvLine recognises a crontab environment assignment the way cron
// does: NAME = VALUE with optional blanks around '=', the name and the value
// optionally quoted. A line whose text before '=' holds a blank is an entry.
func parseEnvLine(line string) (string, string, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return "", "", false
	}
	name, value, ok := strings.Cut(trimmed, "=")
	if !ok {
		return "", "", false
	}
	name, value = unquote(strings.TrimSpace(name)), unquote(strings.TrimSpace(value))
	if name == "" || strings.ContainsAny(name, " \t") {
		return "", "", false
	}
	return name, value, true
}

func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

func parseCronLine(line string, allowReboot bool) (string, string, bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return "", "", false
	}
	if _, _, ok := parseEnvLine(trimmed); ok {
		return "", "", false
	}
	need := 5
	if strings.HasPrefix(trimmed, "@") {
		need = 1
	}
	rem, parts := trimmed, make([]string, 0, need)
	for range need {
		idx := strings.IndexAny(rem, " \t")
		if idx <= 0 {
			return "", "", false
		}
		parts, rem = append(parts, rem[:idx]), strings.TrimLeft(rem[idx+1:], " \t")
	}
	if rem == "" {
		return "", "", false
	}
	sched, err := parseSchedule(strings.Join(parts, " "), allowReboot)
	return sched, rem, err == nil
}

func validCronField(raw string, minVal, maxVal int) bool {
	for _, item := range strings.Split(raw, ",") {
		base, stepPart, hasStep := strings.Cut(item, "/")
		if item == "" || (hasStep && (strings.Contains(stepPart, "/") || (base != "*" && !strings.Contains(base, "-")))) {
			return false
		}
		if hasStep {
			if step, ok := parseUint(stepPart); !ok || step < 1 || step > maxVal-minVal+1 {
				return false
			}
		}
		if base == "*" {
			continue
		}
		if a, b, isRange := strings.Cut(base, "-"); isRange {
			s, ok1 := parseUint(a)
			e, ok2 := parseUint(b)
			if strings.Contains(b, "-") || !ok1 || !ok2 || s > e || s < minVal || e > maxVal {
				return false
			}
		} else if n, ok := parseUint(base); !ok || n < minVal || n > maxVal {
			return false
		}
	}
	return raw != ""
}

func parseUint(s string) (int, bool) {
	if len(s) == 0 || len(s) > 2 || strings.Trim(s, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	return n, err == nil
}

func checkNoControls(s, label string) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("%s must be valid UTF-8", label)
	}
	if strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f || r == '\u2028' || r == '\u2029' }) {
		return fmt.Errorf("%s must be single-line text without control characters", label)
	}
	return nil
}

func formatCandidates(entries []Entry) string {
	if len(entries) == 0 {
		return "none"
	}
	parts := make([]string, len(entries))
	for i, e := range entries {
		if e.Managed {
			parts[i] = fmt.Sprintf("id=%s(name=%s,line=%d)", e.ID, e.Name, e.Line)
		} else {
			parts[i] = fmt.Sprintf("line=%d(hash=%s)", e.Line, e.Hash[:12])
		}
	}
	return strings.Join(parts, ", ")
}
