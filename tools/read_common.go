package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/internal/safefs"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/shell"
	"github.com/glebenator/cvkeharness/securitypolicy"
)

// ReadConfig configures the typed read tools (file_read, file_search,
// log_inspect, service_inspect). The zero value is the production default.
type ReadConfig struct {
	// Home expands "~" in path arguments and anchors the protected set. It
	// must be an existing absolute directory; the constructors fail
	// otherwise, because without it the home-relative deny entries (~/.ssh,
	// ~/Library/Keychains, the harness state) would silently vanish.
	// Default: os.UserHomeDir.
	Home string
	// WorkDir resolves relative path arguments. Default: os.Getwd at
	// construction; relative paths are rejected when it is unknown.
	WorkDir string
	// Protected is the deny list. Default: protected.New(Home). A set built
	// without a home (Set.Home() == "") is refused.
	Protected *protected.Set
	// OutputBytes bounds each Result.Output, and each error message, in
	// full (policy limits.output_bytes). Default 8192; clamped to
	// [512, 1 MiB].
	OutputBytes int
	// TrustedPath is the fixed list of absolute directories journalctl,
	// systemctl and launchctl are resolved from, and the child's PATH; the
	// process PATH and the working directory are never consulted.
	// Default: /usr/bin, /bin, /usr/sbin, /sbin.
	TrustedPath []string
	// LogDir is the only directory log_inspect source=file may read under.
	// Default /var/log.
	LogDir string
	// UntrustedRoots marks reads from operator-designated third-party directories.
	UntrustedRoots []string
	// CommandTimeout bounds each diagnostic command (its whole process
	// group is killed when it elapses) and the wall-clock time of each
	// file_search walk. Default 10s.
	CommandTimeout time.Duration
	// GOOS selects the service and journal backends. Default runtime.GOOS;
	// tests override it to exercise both backends on one host.
	GOOS string
	// Sandbox is the Tier A runner for the diagnostic commands (journalctl,
	// systemctl, launchctl). Nil means confinement is unavailable.
	Sandbox sandbox.Runner
	// Mode is the effective sandbox mode (Config.EffectiveSandboxMode).
	// It decides what a diagnostic command does when it cannot run
	// confined, the way the shell tool does for its reads:
	//
	//   - confinement available: the command runs under Tier A
	//     (Runner.Prepare, sandbox.TierA, Spec.Local for commands that need
	//     no socket) with no approval of its own;
	//   - unavailable, Mode required (or unset): the call is refused with a
	//     *RefusalError from Precheck, Effects and Run, never a card;
	//   - unavailable, Mode preferred: Effects adds a commands.unknown
	//     effect ("Tier A is unavailable and unconfined execution requires
	//     approval", the shell's wording), Review returns an UNCONFINED
	//     card, and Run launches the command only for an approved call (a
	//     context marked WithGrantRequired); the result says UNCONFINED.
	//
	// launchctl cannot run under macOS Seatbelt (launchd refuses a
	// sandboxed client: "Operation not permitted"), so on macOS a
	// service_inspect command always takes the unavailable path. In-process
	// reads (file_read, file_search, log files) are not affected.
	Mode config.SandboxMode
	// Scrub names environment variables that hold secrets (the env:// refs
	// in the config). They never reach a diagnostic subprocess.
	Scrub []string
}

// readEnv is a ReadConfig with defaults applied.
type readEnv struct {
	home, workDir, logDir, goos string
	set                         protected.Set
	fs                          *safefs.FS
	outputBytes                 int
	trustedPath                 []string
	timeout                     time.Duration
	sandbox                     sandbox.Runner
	mode                        config.SandboxMode
	scrub                       []string
	// defaultPath is set when trustedPath is the built-in system list:
	// binaries found there must then be system-owned (proc.Resolve).
	defaultPath    bool
	untrustedRoots []string
}

func newReadEnv(cfg ReadConfig) (*readEnv, error) {
	e := &readEnv{home: cfg.Home, workDir: cfg.WorkDir, logDir: cfg.LogDir, goos: cfg.GOOS,
		outputBytes: cfg.OutputBytes, trustedPath: cfg.TrustedPath, timeout: cfg.CommandTimeout, sandbox: cfg.Sandbox,
		mode: cfg.Mode, untrustedRoots: slices.Clone(cfg.UntrustedRoots), scrub: slices.Clone(cfg.Scrub)}
	if e.home == "" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return nil, fmt.Errorf("typed read tools need the operator's home directory to build the deny list: %v", err)
		}
		e.home = home
	}
	if !filepath.IsAbs(e.home) {
		return nil, fmt.Errorf("typed read tools: home %q is not absolute", e.home)
	}
	if info, err := os.Stat(e.home); err != nil || !info.IsDir() {
		return nil, fmt.Errorf("typed read tools: home %s is not an existing directory", e.home)
	}
	e.home = filepath.Clean(e.home)
	if e.workDir == "" {
		e.workDir, _ = os.Getwd()
	}
	if cfg.Protected != nil {
		e.set = *cfg.Protected
	} else {
		e.set = protected.New(e.home)
	}
	if e.set.Home() == "" {
		return nil, errors.New("typed read tools: the protected set has no home-relative entries")
	}
	fsys, err := safefs.New(safefs.Options{Protected: &e.set})
	if err != nil {
		return nil, fmt.Errorf("typed read tools: %w", err)
	}
	e.fs = fsys
	if e.logDir == "" {
		e.logDir = "/var/log"
	}
	if e.goos == "" {
		e.goos = runtime.GOOS
	}
	switch {
	case e.outputBytes == 0:
		e.outputBytes = 8192
	case e.outputBytes < 512:
		e.outputBytes = 512
	case e.outputBytes > 1<<20:
		e.outputBytes = 1 << 20
	}
	if len(e.trustedPath) == 0 {
		e.trustedPath = []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"}
		e.defaultPath = true
	}
	if e.timeout <= 0 {
		e.timeout = 10 * time.Second
	}
	return e, nil
}

// errNotConstructed is returned by a tool value that did not come from its
// constructor (and so has no deny list).
var errNotConstructed = errors.New("typed read tool used without its constructor; refusing to run without a deny list")

// ready reports whether e may run: it exists and its safefs is guarded.
func (e *readEnv) ready() error {
	if e == nil || e.fs == nil || !e.fs.Guarded() {
		return errNotConstructed
	}
	return nil
}

// ErrNotApprovable marks a refusal that no approval can lift: the call
// targets a protected or credential path, which the typed read tools refuse
// whatever the policy or the operator says.
var ErrNotApprovable = errors.New("refused; no approval can allow it")

// RefusalError is the typed refusal returned by Precheck (and by Run for
// the same arguments). For the typed read tools it wraps ErrNotApprovable
// and safefs.ErrProtected. A tool refusing for another reason (the shell
// tool: policy denial, unavailable sandbox, ...) sets Cause, and the error
// then wraps ErrNotApprovable and Cause.
type RefusalError struct {
	Tool   string
	Target string
	Reason string
	Cause  error
}

func (e *RefusalError) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("%s refused: %s; no approval can allow it", e.Tool, e.Reason)
	}
	if strings.HasPrefix(e.Reason, "resolves ") || strings.HasPrefix(e.Reason, "path that resolves") {
		return fmt.Sprintf("%s refused: %s %s; typed read tools never read it and no approval can allow it", e.Tool, e.Target, strings.TrimPrefix(e.Reason, "path that "))
	}
	return fmt.Sprintf("%s refused: %s is a %s; typed read tools never read it and no approval can allow it", e.Tool, e.Target, e.Reason)
}

// Unwrap lets errors.Is match ErrNotApprovable and safefs.ErrProtected (or
// Cause, when set).
func (e *RefusalError) Unwrap() []error {
	if e.Cause != nil {
		return []error{ErrNotApprovable, e.Cause}
	}
	return []error{ErrNotApprovable, safefs.ErrProtected}
}

// Prechecker is an optional interface for tools that can refuse a call
// outright, from its arguments alone, before authorization.
//
// Contract for the agent loop (S1-13): call Precheck when the tool
// implements it, before Effects and before consulting approval.Broker (the
// dispatcher calls it first; Precheck must be safe to call before, after
// or without Effects and must not change any state). An error
// wrapping ErrNotApprovable is a final refusal: return it to the model as
// the tool result and never show an approval card for it (approving would
// only lead to Run refusing the same call). Any other error is an argument
// error and is reported the same way. Effects still declares
// data.credential_access for such calls so the decision is audited.
//
// file_read, file_search, log_inspect, service_inspect and shell implement
// it; for the file reads the refusal is the lexical one (the path as
// given), and for the diagnostic commands it is also the required-mode
// refusal when Tier A is unavailable. safefs still enforces the deny list
// on the resolved path, the opened handle's path and the file identity at
// run time.
type Prechecker interface {
	Precheck(args json.RawMessage) error
}

// startupReason is the refusal reason for shell startup files and VCS
// internals (see shell.StartupPath).
const startupReason = "shell startup file or version-control internals"

// denied applies the typed reads' deny rule to one path: the protected set
// and credential names, plus shell startup files and VCS internals, which
// the shell classifier also refuses to read (shell.StartupPath).
func (e *readEnv) denied(target string) (string, bool) {
	if reason, denied := e.set.Denied(target); denied {
		return reason, true
	}
	if shell.StartupPath(target) {
		return startupReason, true
	}
	return "", false
}

// refuseProtected returns a RefusalError when target is lexically denied.
func (e *readEnv) refuseProtected(tool, target string) error {
	if reason, denied := e.denied(target); denied {
		return &RefusalError{Tool: tool, Target: target, Reason: reason}
	}
	return nil
}

// refuseResolved refuses an opened file whose real path is a startup file
// or VCS internals (safefs has already refused protected targets). The
// message names the operand as given, never the resolved file.
func (e *readEnv) refuseResolved(tool, operand, real string) error {
	if !shell.StartupPath(real) {
		return nil
	}
	return &RefusalError{Tool: tool, Target: operand, Reason: "path that resolves to a " + startupReason}
}

// decodeReadArgs strictly decodes one JSON object: unknown fields, trailing
// data and non-objects are errors so malformed calls fail closed.
func decodeReadArgs(raw json.RawMessage, v any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("arguments must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("invalid arguments: trailing data after object")
	}
	return nil
}

// absPath turns a model-supplied path into an absolute path. "~" and "~/x"
// expand to Home; "~user" and control characters are rejected. Components
// are kept as given (no lexical cleaning): ".." after a symlink means the
// real parent of the symlink's target, and safefs resolves it that way
// inside its descriptor walk, exactly as the OS would.
func (e *readEnv) absPath(p string) (string, error) {
	if p == "" {
		return "", errors.New("path is required")
	}
	if len(p) > 4096 {
		return "", errors.New("path longer than 4096 bytes")
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("path contains control characters")
		}
	}
	if !utf8.ValidString(p) {
		return "", errors.New("path is not valid UTF-8")
	}
	sep := string(filepath.Separator)
	switch {
	case p == "~":
		p = e.home
	case strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`):
		p = strings.TrimSuffix(e.home, sep) + sep + p[2:]
	case strings.HasPrefix(p, "~"):
		return "", errors.New("only ~ and ~/ are expanded")
	case !filepath.IsAbs(p):
		if e.workDir == "" {
			return "", errors.New("relative path but working directory unknown")
		}
		p = strings.TrimSuffix(e.workDir, sep) + sep + p
	}
	if len(p) > 4096 {
		return "", errors.New("path longer than 4096 bytes")
	}
	return p, nil
}

// TaintForPath applies the shared taint rule (documented once, in
// internal/shell/taint.go) to a resolved file path: it returns "log" for a
// log file, "temp" for a file under a shared temp location, "shared"
// for other third-party-writable paths, and "" for an ordinary file.
// file_read, file_search, log_inspect and the shell all use it.
func TaintForPath(realPath string) string { return shell.PathTaint(realPath) }

func (e *readEnv) pathTainter() *shell.PathTainter {
	return shell.NewPathTainter(e.goos, e.home, e.untrustedRoots, e.logDir)
}

func taintLabel(t *shell.PathTainter, tool, realPath, original string) string {
	if kind := t.Kind(realPath, original); kind != "" {
		return tool + ":" + kind + ":" + realPath
	}
	return ""
}

// readEffects classifies reading target: a known read, plus credential
// access when the path is lexically protected, so policy denies it up front
// and the refusal is audited. Precheck refuses the same call before any
// approval; safefs re-checks the real path at run time.
func (e *readEnv) readEffects(detail, target string) []securitypolicy.Effect {
	effects := []securitypolicy.Effect{{Setting: securitypolicy.SettingReadCommands, Detail: detail, Target: target}}
	if reason, denied := e.denied(target); denied {
		effects = append(effects, securitypolicy.Effect{
			Setting: securitypolicy.SettingCredentialAccess,
			Detail:  "target is a " + reason + "; typed read tools always refuse it",
			Target:  target,
		})
	}
	return effects
}

// openError explains a safefs refusal of operand to the model. A protected
// or credential target is described through its protected entry ("path
// resolves into ~/.ssh"), as the shell does, never by the resolved file
// name, which a symlink could otherwise reveal.
func (e *readEnv) openError(tool, operand string, err error) error {
	switch {
	case errors.Is(err, safefs.ErrProtected):
		return &RefusalError{Tool: tool, Target: operand,
			Reason: strings.TrimPrefix(shell.ProtectedDetail(safefs.ProtectedEntry(err), e.home), "path ") + " (a protected or credential path)"}
	case errors.Is(err, safefs.ErrPseudoFS):
		return fmt.Errorf("%s refused: kernel pseudo-file; use log_inspect/service_inspect or the shell: %w", tool, err)
	}
	return fmt.Errorf("%s refused: %w", tool, err)
}

// maskSlack is extra raw input kept beyond the output cap so a secret that
// straddles the cap is masked whole before the output is cut.
const maskSlack = 8192

const truncationNote = "\n[output truncated]"

// finish masks header and body, then bounds the body so the whole Output
// fits limit bytes, cutting at a UTF-8 boundary and keeping the end of the
// body when keepEnd is set (tails, where the newest lines matter). Masking
// happens before the cut so a secret straddling the cap is masked whole;
// callers read maskSlack bytes beyond the cap for that reason. The header is
// clipped too when it alone would not fit, so limit is never exceeded.
func finish(header, body string, truncated, keepEnd bool, limit int) Result {
	header, body = secrets.Mask(header), secrets.Mask(body)
	if max := limit - len(truncationNote); len(header) > max {
		header, truncated = clipHead(header, max), true
		body = ""
	}
	room := limit - len(header) - len(truncationNote)
	if room < 0 {
		room = 0
	}
	if len(body) > room {
		truncated = true
		if keepEnd {
			body = clipTail(body, room)
		} else {
			body = clipHead(body, room)
		}
	}
	out := header + body
	if truncated {
		out += truncationNote
	}
	return Result{Output: out, Truncated: truncated}
}

// clipHead keeps at most n leading bytes of s, cut at a rune boundary.
func clipHead(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// clipTail keeps at most n trailing bytes of s, cut at a rune boundary.
func clipTail(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return s
	}
	cut := len(s) - n
	for cut < len(s) && !utf8.RuneStart(s[cut]) {
		cut++
	}
	return s[cut:]
}

// notice is a one-line Output (binary file, unsupported OS) under the same
// masking and cap as every other Output.
func (e *readEnv) notice(text string) Result {
	return finish("", text, false, false, e.outputBytes)
}

// seal is the single exit of every typed read tool's Run: whatever path
// produced the result, the complete Output and the error message fit the
// output cap. Tools format their content with finish; seal guarantees the
// bound even for paths that did not.
func (e *readEnv) seal(res Result, err error) (Result, error) {
	limit := 8192
	if e != nil {
		limit = e.outputBytes
	}
	if len(res.Output) > limit {
		res.Output = clipHead(secrets.Mask(res.Output), limit-len(truncationNote)) + truncationNote
		res.Truncated = true
	}
	if err != nil {
		if msg := err.Error(); len(msg) > limit {
			err = &cappedError{msg: clipHead(secrets.Mask(msg), limit-len(" [truncated]")) + " [truncated]", err: err}
		}
	}
	return res, err
}

// cappedError shortens an error message while keeping errors.Is/As.
type cappedError struct {
	msg string
	err error
}

func (c *cappedError) Error() string { return c.msg }
func (c *cappedError) Unwrap() error { return c.err }

// looksBinary reports NUL bytes or mostly invalid UTF-8 in a sample.
func looksBinary(sample []byte) bool {
	if bytes.IndexByte(sample, 0) >= 0 {
		return true
	}
	invalid := 0
	for len(sample) > 0 {
		r, size := utf8.DecodeRune(sample)
		if r == utf8.RuneError && size == 1 && len(sample) >= utf8.UTFMax {
			invalid++
		}
		sample = sample[size:]
	}
	return invalid > 8
}

// ctxReader fails every Read and Seek once ctx is done, so a long scan
// stops at the next call.
type ctxReader struct {
	ctx context.Context
	f   io.ReadSeeker
}

func (r ctxReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.f.Read(p)
}

func (r ctxReader) Seek(off int64, whence int) (int64, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.f.Seek(off, whence)
}

// readWithContext runs fn over f and honours ctx: f is wrapped so every
// Read checks ctx, and fn runs in a goroutine that is abandoned when ctx is
// done; f is then closed, so a read stuck in the kernel (a hung network
// filesystem) ends as soon as the kernel lets it, and the call returns
// ctx.Err() immediately. Regular files are not pollable, so read deadlines
// cannot be set on them; this is the portable equivalent.
func readWithContext[T any](ctx context.Context, f *os.File, fn func(ctxReader) (T, error)) (T, error) {
	var zero T
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	type outcome struct {
		v   T
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		v, err := fn(ctxReader{ctx: ctx, f: f})
		done <- outcome{v, err}
	}()
	select {
	case o := <-done:
		if o.err != nil && ctx.Err() != nil {
			return zero, ctx.Err()
		}
		return o.v, o.err
	case <-ctx.Done():
		f.Close()
		return zero, ctx.Err()
	}
}

// Line-preserving masking. secrets.Mask works on complete records and may
// collapse a multi-line secret (a PEM block, a YAML block scalar) into one
// token, which would shift line numbers and break the mapping back to the
// file. maskLines groups lines into records, masks each record whole and
// maps the result back line by line: a record whose line count survives
// masking is used as masked; otherwise its unchanged leading and trailing
// lines are kept and every line in between is replaced by redactedLine.

const redactedLine = "[REDACTED]"

var (
	payloadLine  = regexp.MustCompile(`^[A-Za-z0-9+/]{8,}={0,2}$`)
	armorMeta    = regexp.MustCompile(`^(?:Proc-Type|DEK-Info|Version|Comment):`)
	pemBoundary  = regexp.MustCompile(`^-----(?:BEGIN|END) [A-Z0-9 ]+-----$`)
	pemEnd       = regexp.MustCompile(`^-----END [A-Z0-9 ]+-----$`)
	armorCRC     = regexp.MustCompile(`^=[A-Za-z0-9+/]{4}$`)
	tokenLikeArg = regexp.MustCompile(`^\S{8,}$`)
)

// continuation reports a line that may belong to the record before it: an
// indented line, armored payload or metadata, or a PEM END line.
func continuation(line string) bool {
	if line != "" && (line[0] == ' ' || line[0] == '\t') {
		return true
	}
	t := strings.TrimRight(line, "\r")
	return payloadLine.MatchString(t) || armorMeta.MatchString(t) || pemEnd.MatchString(t) || armorCRC.MatchString(t)
}

// maskLines masks lines (without their newlines) and returns the same
// number of lines.
func maskLines(lines []string) []string {
	out := make([]string, 0, len(lines))
	for start := 0; start < len(lines); {
		end := start + 1
		inPEM := strings.HasPrefix(strings.TrimSpace(lines[start]), "-----BEGIN ")
		for end < len(lines) {
			l := lines[end]
			if inPEM && strings.TrimSpace(l) == "" {
				end++ // armor may separate metadata from payload by a blank line
				continue
			}
			if !continuation(l) {
				break
			}
			end++
			if pemEnd.MatchString(strings.TrimSpace(l)) {
				break
			}
		}
		out = append(out, maskRecord(lines[start:end])...)
		start = end
	}
	return out
}

func maskRecord(rec []string) []string {
	joined := strings.Join(rec, "\n")
	masked := secrets.Mask(joined)
	if masked == joined {
		return rec
	}
	m := strings.Split(masked, "\n")
	if len(m) == len(rec) {
		return m
	}
	p := 0
	for p < len(rec) && p < len(m) && rec[p] == m[p] {
		p++
	}
	s := 0
	for s < len(rec)-p && s < len(m)-p && rec[len(rec)-1-s] == m[len(m)-1-s] {
		s++
	}
	out := append([]string(nil), rec[:p]...)
	for i := p; i < len(rec)-s; i++ {
		out = append(out, redactedLine)
	}
	return append(out, rec[len(rec)-s:]...)
}

// suspectLeading counts the leading lines of a window whose start may have
// cut a multi-line secret: armored payload, armor metadata or checksums, a
// PEM boundary, blank lines between them, and indented single tokens (a
// YAML block scalar cut from its key). Those lines are withheld rather than
// shown, because their header (and so masking's evidence) is outside the
// window.
func suspectLeading(lines []string) int {
	n := 0
	for n < len(lines) {
		t := strings.TrimRight(lines[n], "\r")
		trimmed := strings.TrimSpace(t)
		switch {
		case payloadLine.MatchString(t), armorMeta.MatchString(t), armorCRC.MatchString(t), pemBoundary.MatchString(trimmed):
		case trimmed == "" && n > 0:
		case t != trimmed && tokenLikeArg.MatchString(trimmed):
		default:
			return n
		}
		n++
		if pemEnd.MatchString(trimmed) {
			return n
		}
	}
	return n
}

func withheldNote(n int) string {
	return fmt.Sprintf("[%d leading line(s) withheld: they may continue a secret that begins before this window]", n)
}

// trustedBinary resolves name in the fixed trusted PATH only, with
// proc.Resolve (the shell's resolver): the result is the symlink-free real
// path that is executed. With the built-in system path the binary must also
// be system-owned; an operator-configured TrustedPath is trusted as given.
func (e *readEnv) trustedBinary(name string) (string, error) {
	for _, dir := range e.trustedPath {
		if !filepath.IsAbs(dir) {
			continue
		}
		r, err := proc.Resolve(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		if e.defaultPath && !r.SystemOwned {
			return "", fmt.Errorf("%s in %s is not system-owned", name, dir)
		}
		return r.RealPath, nil
	}
	return "", fmt.Errorf("%s not found in trusted path %s", name, strings.Join(e.trustedPath, string(os.PathListSeparator)))
}

// unconfinedDetail is the shell's wording for the effect and reason that
// make an unconfined read need approval.
const unconfinedDetail = "Tier A is unavailable and unconfined execution requires approval"

// diagRoute is how one diagnostic command runs.
type diagRoute struct {
	confined bool
	// local sets sandbox.Spec.Local (no sockets) for a confined command.
	local bool
}

// route decides how the diagnostic command name runs (see ReadConfig.Mode):
// confined when Tier A is available and the command can run under it,
// unconfined (with approval) in preferred mode, otherwise a refusal.
// journalctl reads journal files and needs no socket (Spec.Local);
// systemctl must reach the systemd manager over its Unix socket, so it is
// confined without Local; launchctl cannot run under Seatbelt at all.
func (e *readEnv) route(tool, name string) (diagRoute, error) {
	canConfine := !(name == "launchctl" && e.goos == "darwin")
	if canConfine && e.sandbox != nil && e.sandbox.Status().Available {
		return diagRoute{confined: true, local: name == "journalctl"}, nil
	}
	if e.mode == config.SandboxPreferred {
		return diagRoute{}, nil
	}
	reason := "Tier A confinement is unavailable"
	if !canConfine {
		reason = name + " cannot run under the macOS sandbox"
	}
	return diagRoute{}, &RefusalError{Tool: tool, Reason: reason + " and the sandbox mode is required, so " + name + " is not run",
		Cause: sandbox.ErrUnavailable}
}

// diagEffects adds the unconfined-execution effect to a diagnostic's read
// effect when it would run unconfined. In required mode without
// confinement it returns the read effect together with the refusal, as the
// shell tool's Effects does.
func (e *readEnv) diagEffects(tool, name string, effects []securitypolicy.Effect) ([]securitypolicy.Effect, error) {
	r, err := e.route(tool, name)
	if err != nil {
		return effects, err
	}
	if !r.confined {
		effects = append(effects, securitypolicy.Effect{Setting: securitypolicy.SettingUnknownCommands, Detail: unconfinedDetail, Target: name})
	}
	return effects, nil
}

// diagCard is the Review card of a diagnostic command: a confined read, or
// an UNCONFINED one that needs approval.
func (e *readEnv) diagCard(tool, name string, argv []string, effects []securitypolicy.Effect) approval.EffectCard {
	r, _ := e.route(tool, name)
	card := approval.EffectCard{
		Action: tool, Command: secrets.Mask(strings.Join(argv, " ")), Effects: effects,
		Reversibility: approval.Reversible, Target: approval.Target{Host: "localhost"}, Confined: r.confined,
		Summary: "Confined read-only diagnostic (" + name + ")",
	}
	if !r.confined {
		card.Summary = "UNCONFINED read-only diagnostic (" + name + "): " + unconfinedDetail
	}
	card.Tier = approval.MinimumTier(card)
	if !r.confined && card.Tier < approval.Tier1 {
		card.Tier = approval.Tier1
	}
	return card
}

// diagnostic is the output of one read-only diagnostic command.
type diagnostic struct {
	out       string
	truncated bool
	exitCode  int
	// status is "" for a normal exit, else why the command did not finish:
	// a timeout or a cancellation (its process group was killed).
	status string
	// confined reports that the command ran under Tier A.
	confined bool
}

// confinementNote is the result text's statement of how the command ran.
func (d diagnostic) confinementNote() string {
	if d.confined {
		return "\n[ran confined (Tier A)]"
	}
	return "\n[ran UNCONFINED: " + unconfinedDetail + "; the operator approved it]"
}

// mark sets Failed on a diagnostic result whose command could not finish
// (timed out or canceled). A non-zero exit is an answer, not a failure.
func (d diagnostic) mark(res Result) Result {
	if d.status != "" {
		res.Failed, res.FailDetail = true, d.status
	}
	return res
}

// statusLine describes how a diagnostic command ended, so the model can
// tell a timeout, a cancellation and a non-zero exit apart.
func (d diagnostic) statusLine(name string) string {
	switch {
	case d.status != "":
		return fmt.Sprintf("\n[%s %s; its process group was killed and the output may be partial]", name, d.status)
	case d.exitCode != 0:
		return fmt.Sprintf("\n[%s exited with status %d]", name, d.exitCode)
	}
	return ""
}

// diagEnvFixed overrides the Tier A environment for diagnostic commands:
// C locale, no colours, and every pager disabled (with --no-pager in argv).
var diagEnvFixed = [][2]string{
	{"LANG", "C"}, {"LC_ALL", "C"}, {"TERM", "dumb"}, {"NO_COLOR", "1"}, {"PAGER", "cat"},
	{"SYSTEMD_PAGER", ""}, {"SYSTEMD_LESS", ""}, {"SYSTEMD_COLORS", "0"}, {"SYSTEMD_URLIFY", "0"},
}

// setEnv replaces or appends KEY=value in vars.
func setEnv(vars []string, key, value string) []string {
	for i, kv := range vars {
		if k, _, _ := strings.Cut(kv, "="); k == key {
			vars[i] = key + "=" + value
			return vars
		}
	}
	return append(vars, key+"="+value)
}

// runDiagnostic is the single process-creation point of the typed read
// tools. argv is fixed by the caller with every model value already
// validated and passed as --opt=value; argv[0] is resolved from the trusted
// PATH. The child runs through proc.Run (Tier A rules: no privilege
// launcher, its own session, whole-group kill on timeout or cancel, capped
// capture) with no stdin and proc's Tier A environment (no passthrough,
// private TMPDIR, daemon selectors removed) plus diagEnvFixed and extraEnv.
func (e *readEnv) runDiagnostic(ctx context.Context, tool string, extraEnv []string, argv ...string) (diagnostic, error) {
	route, err := e.route(tool, argv[0])
	if err != nil {
		return diagnostic{}, err
	}
	if !route.confined && !grantRequired(ctx) {
		return diagnostic{}, fmt.Errorf("%s not run: %s, and this call was not approved (the policy allowed it without asking); use the shell tool or ask the operator to approve", argv[0], unconfinedDetail)
	}
	bin, err := e.trustedBinary(argv[0])
	if err != nil {
		return diagnostic{}, err
	}
	env, err := proc.Env(proc.TierA, proc.EnvOptions{Scrub: e.scrub})
	if err != nil {
		return diagnostic{}, err
	}
	defer env.Cleanup()
	vars := setEnv(env.Vars, "PATH", strings.Join(e.trustedPath, string(os.PathListSeparator)))
	for _, kv := range diagEnvFixed {
		vars = setEnv(vars, kv[0], kv[1])
	}
	for _, kv := range extraEnv {
		k, v, _ := strings.Cut(kv, "=")
		vars = setEnv(vars, k, v)
	}
	cmd, cleanup, err := e.diagCommand(ctx, route, bin, argv[1:], vars)
	if err != nil {
		return diagnostic{}, err
	}
	defer cleanup()
	res, err := proc.Run(ctx, proc.Options{
		Tier: proc.TierA, Timeout: e.timeout,
		StdoutCap: e.outputBytes + maskSlack, StderrCap: 4096,
	}, cmd)
	if err != nil {
		return diagnostic{}, fmt.Errorf("run %s: %w", argv[0], err)
	}
	d := diagnostic{out: string(res.Stdout), truncated: res.StdoutTruncated, exitCode: res.ExitCode(), confined: route.confined}
	if d.truncated {
		// The cap cut a line; masking cannot judge a partial record.
		if i := strings.LastIndexByte(d.out, '\n'); i >= 0 {
			d.out = d.out[:i+1]
		} else {
			d.out = ""
		}
	}
	if stderr := strings.TrimSpace(string(res.Stderr)); stderr != "" && (d.exitCode != 0 || d.out == "") {
		d.out += "\n[stderr]\n" + stderr + "\n"
	}
	switch {
	case res.TimedOut:
		d.status = "timed out after " + e.timeout.String()
	case res.Canceled:
		d.status = "was canceled"
	}
	if st := res.Stages[0]; st.Err != nil && d.status == "" {
		return d, fmt.Errorf("run %s: %w", argv[0], st.Err)
	}
	return d, nil
}

// diagCommand builds the unstarted command for one diagnostic: through
// Runner.Prepare (Tier A, the sanitized env, cwd /) when route is
// confined, otherwise a plain command for an approved unconfined run.
func (e *readEnv) diagCommand(ctx context.Context, route diagRoute, bin string, args, env []string) (*exec.Cmd, func(), error) {
	if !route.confined {
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Env = env
		cmd.Dir = string(filepath.Separator)
		return cmd, func() {}, nil
	}
	p, err := e.sandbox.Prepare(ctx, sandbox.Spec{
		Tier: sandbox.TierA, Argv: append([]string{bin}, args...), Dir: string(filepath.Separator), Env: env,
		Local: route.local,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("tier A sandbox for %s: %w", filepath.Base(bin), err)
	}
	if p == nil || p.Cmd == nil {
		return nil, nil, fmt.Errorf("tier A sandbox for %s returned no command", filepath.Base(bin))
	}
	cleanup := p.Cleanup
	if cleanup == nil {
		cleanup = func() {}
	}
	return p.Cmd, cleanup, nil
}

// userRuntimeRoot is where systemd keeps per-user runtime directories.
var userRuntimeRoot = "/run/user"

// userBusEnv returns exactly the variable systemctl --user needs to find
// the caller's service manager: XDG_RUNTIME_DIR=/run/user/<uid>, after
// checking that it is a real directory (not a symlink) owned by the uid
// with mode 0700. Nothing else (no DBUS_SESSION_BUS_ADDRESS) is taken from
// the parent; systemctl derives the bus from the directory.
func userBusEnv() ([]string, error) {
	uid := os.Getuid()
	dir := filepath.Join(userRuntimeRoot, strconv.Itoa(uid))
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("scope=user needs the user runtime directory %s: %w", dir, err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("scope=user: %s is not a directory", dir)
	}
	if info.Mode().Perm() != 0o700 {
		return nil, fmt.Errorf("scope=user: %s has mode %04o, want 0700", dir, info.Mode().Perm())
	}
	if owner, ok := fileOwner(info); !ok || owner != uid {
		return nil, fmt.Errorf("scope=user: %s is not owned by uid %d", dir, uid)
	}
	return []string{"XDG_RUNTIME_DIR=" + dir}, nil
}
