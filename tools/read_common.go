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
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/internal/safefs"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/securitypolicy"
)

// ReadConfig configures the typed read tools (file_read, file_search,
// log_inspect, service_inspect). The zero value is the production default.
type ReadConfig struct {
	// Home expands "~" in path arguments and anchors the protected set.
	// Default: os.UserHomeDir.
	Home string
	// WorkDir resolves relative path arguments. Default: os.Getwd at
	// construction; relative paths are rejected when it is unknown.
	WorkDir string
	// Protected is the deny list. Default: protected.New(Home).
	Protected *protected.Set
	// OutputBytes bounds each Result.Output (policy limits.output_bytes).
	// Default 8192; clamped to [512, 1 MiB].
	OutputBytes int
	// TrustedPath is the fixed list of absolute directories journalctl,
	// systemctl and launchctl are resolved from; the process PATH and the
	// working directory are never consulted.
	// Default: /usr/bin, /bin, /usr/sbin, /sbin.
	TrustedPath []string
	// LogDir is the only directory log_inspect source=file may read under.
	// Default /var/log.
	LogDir string
	// CommandTimeout bounds each diagnostic command. Default 10s.
	CommandTimeout time.Duration
	// GOOS selects the service and journal backends. Default runtime.GOOS;
	// tests override it to exercise both backends on one host.
	GOOS string
}

// readEnv is a ReadConfig with defaults applied.
type readEnv struct {
	home, workDir, logDir, goos string
	set                         protected.Set
	fs                          *safefs.FS
	outputBytes                 int
	trustedPath                 []string
	timeout                     time.Duration
}

func newReadEnv(cfg ReadConfig) *readEnv {
	e := &readEnv{home: cfg.Home, workDir: cfg.WorkDir, logDir: cfg.LogDir, goos: cfg.GOOS,
		outputBytes: cfg.OutputBytes, trustedPath: cfg.TrustedPath, timeout: cfg.CommandTimeout}
	if e.home == "" {
		e.home, _ = os.UserHomeDir()
	}
	if e.workDir == "" {
		e.workDir, _ = os.Getwd()
	}
	if cfg.Protected != nil {
		e.set = *cfg.Protected
	} else {
		e.set = protected.New(e.home)
	}
	e.fs = safefs.New(safefs.Options{Protected: &e.set})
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
	}
	if e.timeout <= 0 {
		e.timeout = 10 * time.Second
	}
	return e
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

// absPath turns a model-supplied path into a clean absolute path. "~" and
// "~/x" expand to Home; "~user" and control characters are rejected.
// Cleaning is lexical so the path Effects classifies is the path Run hands
// to safefs; safefs then resolves symlinks itself and re-checks.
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
	switch {
	case p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`):
		if e.home == "" {
			return "", errors.New("cannot expand ~: home directory unknown")
		}
		p = filepath.Join(e.home, p[1:])
	case strings.HasPrefix(p, "~"):
		return "", errors.New("only ~ and ~/ are expanded")
	case !filepath.IsAbs(p):
		if e.workDir == "" {
			return "", errors.New("relative path but working directory unknown")
		}
		p = filepath.Join(e.workDir, p)
	}
	return filepath.Clean(p), nil
}

// readEffects classifies reading target: a known read, plus credential
// access when the path is lexically protected, so policy denies it up front.
// safefs still re-checks the real path at run time.
func (e *readEnv) readEffects(detail, target string) []securitypolicy.Effect {
	effects := []securitypolicy.Effect{{Setting: securitypolicy.SettingReadCommands, Detail: detail, Target: target}}
	if reason, denied := e.set.Denied(target); denied {
		effects = append(effects, securitypolicy.Effect{
			Setting: securitypolicy.SettingCredentialAccess,
			Detail:  "target is a " + reason + "; typed read tools always refuse it",
			Target:  target,
		})
	}
	return effects
}

// maskSlack is extra raw input kept beyond the output cap so a secret that
// straddles the cap is masked whole before the output is cut.
const maskSlack = 8192

const truncationNote = "\n[output truncated]"

// finish masks header and body, then bounds the body so the whole Output
// fits limit bytes, cutting at a UTF-8 boundary and keeping the end of the
// body when keepEnd is set (tails, where the newest lines matter). Masking
// happens before the cut so a secret straddling the cap is masked whole;
// callers read maskSlack bytes beyond the cap for that reason.
func finish(header, body string, truncated, keepEnd bool, limit int) Result {
	header, body = secrets.Mask(header), secrets.Mask(body)
	room := limit - len(header) - len(truncationNote)
	if room < 0 {
		room = 0
	}
	if len(body) > room {
		truncated = true
		if keepEnd {
			cut := len(body) - room
			for cut < len(body) && !utf8.RuneStart(body[cut]) {
				cut++
			}
			body = body[cut:]
		} else {
			cut := room
			for cut > 0 && !utf8.RuneStart(body[cut]) {
				cut--
			}
			body = body[:cut]
		}
	}
	out := header + body
	if truncated {
		out += truncationNote
	}
	return Result{Output: out, Truncated: truncated}
}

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

// trustedBinary resolves name in the fixed trusted PATH only.
func (e *readEnv) trustedBinary(name string) (string, error) {
	for _, dir := range e.trustedPath {
		if !filepath.IsAbs(dir) {
			continue
		}
		candidate := filepath.Join(dir, name)
		info, err := os.Stat(candidate)
		if err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("%s not found in trusted path %s", name, strings.Join(e.trustedPath, string(os.PathListSeparator)))
}

// diagnostic is the output of one read-only diagnostic command.
type diagnostic struct {
	out       string
	truncated bool
	exitCode  int
}

// runDiagnostic is the single process-creation point of the typed read
// tools. argv is fixed by the caller with every model value already
// validated and passed as --opt=value; argv[0] is resolved from the trusted
// PATH. The child gets no stdin, a minimal environment, a timeout and a
// capped combined output.
//
// Integration seam: S1-10 process-group/env hygiene (Setsid, -pid kill) and
// the S1-11/S1-12 Tier A sandbox (sandbox.Runner.Prepare) slot in here.
func (e *readEnv) runDiagnostic(ctx context.Context, argv ...string) (diagnostic, error) {
	bin, err := e.trustedBinary(argv[0])
	if err != nil {
		return diagnostic{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, argv[1:]...)
	cmd.Env = []string{
		"PATH=" + strings.Join(e.trustedPath, string(os.PathListSeparator)),
		"LANG=C", "LC_ALL=C", "TERM=dumb", "NO_COLOR=1",
		"SYSTEMD_PAGER=", "SYSTEMD_COLORS=0", "SYSTEMD_URLIFY=0", "SYSTEMD_LESS=",
	}
	cmd.Dir = string(filepath.Separator)
	buf := &cappedBuffer{max: e.outputBytes + maskSlack}
	cmd.Stdout, cmd.Stderr = buf, buf
	cmd.WaitDelay = 2 * time.Second
	err = cmd.Run()
	d := diagnostic{out: buf.b.String(), truncated: buf.over}
	var exit *exec.ExitError
	switch {
	case ctx.Err() == context.DeadlineExceeded:
		return d, fmt.Errorf("%s timed out after %s", argv[0], e.timeout)
	case errors.As(err, &exit):
		d.exitCode = exit.ExitCode()
	case err != nil:
		return d, fmt.Errorf("run %s: %w", argv[0], err)
	}
	return d, nil
}

// cappedBuffer keeps the first max bytes and drains the rest so the child
// never blocks on a full pipe.
type cappedBuffer struct {
	b    bytes.Buffer
	max  int
	over bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if room := c.max - c.b.Len(); room < len(p) {
		c.over = true
		if room > 0 {
			c.b.Write(p[:room])
		}
		return len(p), nil
	}
	return c.b.Write(p)
}
