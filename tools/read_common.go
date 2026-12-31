// Provides shared configuration, path guards, output capping, and command helpers for read tools.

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
	"github.com/glebenator/cvkeharness/internal/osroot"
	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/internal/safefs"
	"github.com/glebenator/cvkeharness/internal/sandbox"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/shell"
	"github.com/glebenator/cvkeharness/securitypolicy"
)

type ReadConfig struct {
	Home           string
	WorkDir        string
	Protected      *protected.Set
	OutputBytes    int
	TrustedPath    []string
	LogDir         string
	UntrustedRoots []string
	CommandTimeout time.Duration
	GOOS           string
	Sandbox        sandbox.Runner
	Mode           config.SandboxMode
	Scrub          []string
}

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
	defaultPath                 bool
	untrustedRoots              []string
}

func newReadEnv(cfg ReadConfig) (*readEnv, error) {
	e := &readEnv{home: cfg.Home, workDir: cfg.WorkDir, logDir: cfg.LogDir, goos: cfg.GOOS,
		outputBytes: cfg.OutputBytes, trustedPath: cfg.TrustedPath, timeout: cfg.CommandTimeout, sandbox: cfg.Sandbox,
		mode: cfg.Mode, untrustedRoots: slices.Clone(cfg.UntrustedRoots), scrub: slices.Clone(cfg.Scrub)}
	if e.home == "" {
		home, err := osroot.Home()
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
	if !filepath.IsAbs(e.workDir) {
		return nil, fmt.Errorf("typed read tools: working directory %q is not absolute", e.workDir)
	}
	e.workDir = filepath.Clean(e.workDir)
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

var errNotConstructed = errors.New("typed read tool used without its constructor; refusing to run without a deny list")

func (e *readEnv) ready() error {
	if e == nil || e.fs == nil || !e.fs.Guarded() {
		return errNotConstructed
	}
	return nil
}

var ErrNotApprovable = errors.New("refused; no approval can allow it")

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

func (e *RefusalError) Unwrap() []error {
	if e.Cause != nil {
		return []error{ErrNotApprovable, e.Cause}
	}
	return []error{ErrNotApprovable, safefs.ErrProtected}
}

type Prechecker interface {
	Precheck(args json.RawMessage) error
}

const startupReason = "token-bearing shell startup file or git configuration"

func (e *readEnv) denied(target string) (string, bool) {
	if reason, denied := e.set.Denied(target); denied {
		return reason, true
	}
	if shell.StartupSecretPath(target) {
		return startupReason, true
	}
	return "", false
}

func (e *readEnv) refuseProtected(tool, target string) error {
	if reason, denied := e.denied(target); denied {
		return &RefusalError{Tool: tool, Target: target, Reason: reason}
	}
	return nil
}

func (e *readEnv) refuseResolved(tool, operand, real string) error {
	if !shell.StartupSecretPath(real) {
		return nil
	}
	return &RefusalError{Tool: tool, Target: operand, Reason: "path that resolves to a " + startupReason}
}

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

func (e *readEnv) pathTainter() *shell.PathTainter {
	return shell.NewPathTainter(e.goos, e.home, e.untrustedRoots, e.logDir)
}

func taintLabel(t *shell.PathTainter, tool, realPath, original string) string {
	if kind := t.Kind(realPath, original); kind != "" {
		return tool + ":" + kind + ":" + realPath
	}
	return ""
}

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

const maskSlack = 8192

const truncationNote = "\n[output truncated]"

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

func (e *readEnv) notice(text string) Result {
	return finish("", text, false, false, e.outputBytes)
}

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

type cappedError struct {
	msg string
	err error
}

func (c *cappedError) Error() string { return c.msg }
func (c *cappedError) Unwrap() error { return c.err }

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

const redactedLine = "[REDACTED]"

var (
	payloadLine  = regexp.MustCompile(`^[A-Za-z0-9+/]{8,}={0,2}$`)
	armorMeta    = regexp.MustCompile(`^(?:Proc-Type|DEK-Info|Version|Comment):`)
	pemBoundary  = regexp.MustCompile(`^-----(?:BEGIN|END) [A-Z0-9 ]+-----$`)
	pemEnd       = regexp.MustCompile(`^-----END [A-Z0-9 ]+-----$`)
	armorCRC     = regexp.MustCompile(`^=[A-Za-z0-9+/]{4}$`)
	tokenLikeArg = regexp.MustCompile(`^\S{8,}$`)
)

func continuation(line string) bool {
	if line != "" && (line[0] == ' ' || line[0] == '\t') {
		return true
	}
	t := strings.TrimRight(line, "\r")
	return payloadLine.MatchString(t) || armorMeta.MatchString(t) || pemEnd.MatchString(t) || armorCRC.MatchString(t)
}

func maskLines(lines []string) []string {
	out := make([]string, 0, len(lines))
	for start := 0; start < len(lines); {
		end := start + 1
		inPEM := strings.HasPrefix(strings.TrimSpace(lines[start]), "-----BEGIN ")
		for end < len(lines) {
			l := lines[end]
			if inPEM && strings.TrimSpace(l) == "" {
				end++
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

const unconfinedDetail = "Tier A is unavailable and unconfined execution requires approval"

type diagRoute struct {
	confined bool
	local    bool
}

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

type diagnostic struct {
	out       string
	truncated bool
	exitCode  int
	status    string
	confined  bool
}

func (d diagnostic) confinementNote() string {
	if d.confined {
		return "\n[ran confined (Tier A)]"
	}
	return "\n[ran UNCONFINED: " + unconfinedDetail + "; the operator approved it]"
}

func (d diagnostic) mark(res Result) Result {
	if d.status != "" {
		res.Failed, res.FailDetail = true, d.status
	}
	return res
}

func (d diagnostic) statusLine(name string) string {
	switch {
	case d.status != "":
		return fmt.Sprintf("\n[%s %s; its process group was killed and the output may be partial]", name, d.status)
	case d.exitCode != 0:
		return fmt.Sprintf("\n[%s exited with status %d]", name, d.exitCode)
	}
	return ""
}

var diagEnvFixed = [][2]string{
	{"LANG", "C"}, {"LC_ALL", "C"}, {"TERM", "dumb"}, {"NO_COLOR", "1"}, {"PAGER", "cat"},
	{"SYSTEMD_PAGER", ""}, {"SYSTEMD_LESS", ""}, {"SYSTEMD_COLORS", "0"}, {"SYSTEMD_URLIFY", "0"},
}

func setEnv(vars []string, key, value string) []string {
	for i, kv := range vars {
		if k, _, _ := strings.Cut(kv, "="); k == key {
			vars[i] = key + "=" + value
			return vars
		}
	}
	return append(vars, key+"="+value)
}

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

var userRuntimeRoot = "/run/user"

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
