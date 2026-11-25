package config

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/termui"
)

const (
	// DefaultExecTimeout bounds exec:// and keychain:// secret resolution.
	DefaultExecTimeout = 5 * time.Second
	// MaxExecOutputBytes caps stdout read from exec:// and keychain:// helpers (64 KiB).
	MaxExecOutputBytes = 64 << 10
	// MaxSecretFileBytes caps bytes read from file:// secrets (64 KiB).
	MaxSecretFileBytes = 64 << 10

	maxExecStderrBytes = 4 << 10
)

// SecretRefKind identifies the scheme of a SecretRef.
type SecretRefKind string

const (
	SecretRefEmpty    SecretRefKind = ""
	SecretRefEnv      SecretRefKind = "env"
	SecretRefFile     SecretRefKind = "file"
	SecretRefExec     SecretRefKind = "exec"
	SecretRefKeychain SecretRefKind = "keychain"
)

// SecretRef is an operator-authored reference to a secret stored outside
// config.yaml. Supported schemes:
//
//   - env://VAR: read from process environment variable VAR (auto-scrubbed
//     from child process environments and forbidden in env_passthrough).
//   - file:///abs/path: read from an absolute, owner-only (0600 or 0400 on
//     Unix) regular file; compatible with systemd LoadCredential=. Trailing
//     CR/LF is trimmed.
//   - exec:///abs/path[?arg=<url-encoded>&arg=<url-encoded>...]: execute an
//     operator-authored fixed argv directly without a shell or variable
//     interpolation, with a 5s timeout, 64 KiB output cap, and sanitized env.
//   - keychain://service/account: read a generic password from the macOS
//     Keychain via fixed-argv /usr/bin/security (macOS only).
//
// Plaintext values are rejected during validation without echoing the value.
type SecretRef string

// IsZero reports whether r is unset or whitespace-only.
func (r SecretRef) IsZero() bool {
	return strings.TrimSpace(string(r)) == ""
}

// String returns the raw reference string.
func (r SecretRef) String() string {
	return string(r)
}

// SafeDisplay returns a display-safe form of r. Valid secret references never
// contain secret material and are returned as-is; invalid or plaintext values
// are replaced with "REDACTED".
func (r SecretRef) SafeDisplay() string {
	if r.IsZero() {
		return ""
	}
	if r.Validate() != nil {
		return "REDACTED"
	}
	return strings.TrimSpace(string(r))
}

// Kind parses the scheme of r and validates its syntax.
func (r SecretRef) Kind() (SecretRefKind, error) {
	s := strings.TrimSpace(string(r))
	if s == "" {
		return SecretRefEmpty, nil
	}
	scheme, _, hasScheme := strings.Cut(s, "://")
	if !hasScheme {
		return "", errors.New(`inline plaintext secret is not allowed; use a secret_ref (env://, file://, exec://, or keychain://) or run "cvkeharness config migrate-secrets"`)
	}
	switch scheme {
	case "env":
		if _, err := parseEnvRef(s); err != nil {
			return "", err
		}
		return SecretRefEnv, nil
	case "file":
		if _, err := parseFileRef(s); err != nil {
			return "", err
		}
		return SecretRefFile, nil
	case "exec":
		if _, err := parseExecRef(s); err != nil {
			return "", err
		}
		return SecretRefExec, nil
	case "keychain":
		if _, _, err := parseKeychainRef(s); err != nil {
			return "", err
		}
		return SecretRefKeychain, nil
	default:
		// Do not echo the rest of the string in case it contains credentials.
		if !isSafeSchemeToken(scheme) {
			return "", errors.New(`inline plaintext secret is not allowed; use a secret_ref (env://, file://, exec://, or keychain://) or run "cvkeharness config migrate-secrets"`)
		}
		return "", fmt.Errorf("unsupported secret_ref scheme %q; supported schemes are env://, file://, exec://, and keychain://", scheme)
	}
}

// Validate checks that r is either empty or a syntactically valid secret_ref.
func (r SecretRef) Validate() error {
	_, err := r.Kind()
	return err
}

// EnvVar returns the environment variable name if r is a valid env:// reference.
func (r SecretRef) EnvVar() (string, bool) {
	v, err := parseEnvRef(strings.TrimSpace(string(r)))
	if err != nil {
		return "", false
	}
	return v, true
}

// FilePath returns the absolute filesystem path if r is a valid file:// reference.
func (r SecretRef) FilePath() (string, bool) {
	p, err := parseFileRef(strings.TrimSpace(string(r)))
	if err != nil {
		return "", false
	}
	return p, true
}

// ExecArgv returns the fixed argv slice if r is a valid exec:// reference.
func (r SecretRef) ExecArgv() ([]string, bool) {
	argv, err := parseExecRef(strings.TrimSpace(string(r)))
	if err != nil {
		return nil, false
	}
	return argv, true
}

// KeychainTarget returns service and account if r is a valid keychain:// reference.
func (r SecretRef) KeychainTarget() (service, account string, ok bool) {
	svc, acct, err := parseKeychainRef(strings.TrimSpace(string(r)))
	if err != nil {
		return "", "", false
	}
	return svc, acct, true
}

// FormatEnvRef constructs an env:// SecretRef for varName.
func FormatEnvRef(varName string) (SecretRef, error) {
	if !isValidEnvVarName(varName) {
		return "", fmt.Errorf("invalid env:// variable name %q; must match [A-Za-z_][A-Za-z0-9_]*", varName)
	}
	return SecretRef("env://" + varName), nil
}

// FormatFileRef constructs a file:///abs/path SecretRef from an absolute path.
func FormatFileRef(absPath string) (SecretRef, error) {
	if absPath == "" {
		return "", errors.New("file:// path must not be empty")
	}
	if containsControlOrNul(absPath) {
		return "", errors.New("file:// path must not contain control characters")
	}
	if !filepath.IsAbs(absPath) {
		return "", fmt.Errorf("file:// path %q must be absolute", absPath)
	}
	clean := filepath.Clean(absPath)
	slash := filepath.ToSlash(clean)
	if !strings.HasPrefix(slash, "/") {
		// Windows drive paths (C:/...) become file:///C:/...
		slash = "/" + slash
	}
	ref := SecretRef("file://" + slash)
	if err := ref.Validate(); err != nil {
		return "", err
	}
	return ref, nil
}

// FormatExecRef constructs an exec:// SecretRef for a fixed argv slice.
// argv[0] must be an absolute path.
func FormatExecRef(argv []string) (SecretRef, error) {
	if len(argv) == 0 || argv[0] == "" {
		return "", errors.New("exec:// requires an absolute executable path in argv[0]")
	}
	if !filepath.IsAbs(argv[0]) {
		return "", fmt.Errorf("exec:// argv[0] %q must be an absolute path", argv[0])
	}
	if containsControlOrNul(argv[0]) {
		return "", errors.New("exec:// argv[0] must not contain control characters")
	}
	slash := filepath.ToSlash(filepath.Clean(argv[0]))
	if !strings.HasPrefix(slash, "/") {
		slash = "/" + slash
	}
	encodedPath := escapeURIPath(slash)
	var b strings.Builder
	b.WriteString("exec://")
	b.WriteString(encodedPath)
	for i, arg := range argv[1:] {
		if strings.ContainsRune(arg, '\x00') {
			return "", fmt.Errorf("exec:// argument %d contains NUL byte", i+1)
		}
		if i == 0 {
			b.WriteByte('?')
		} else {
			b.WriteByte('&')
		}
		b.WriteString("arg=")
		b.WriteString(url.QueryEscape(arg))
	}
	ref := SecretRef(b.String())
	if err := ref.Validate(); err != nil {
		return "", err
	}
	return ref, nil
}

// FormatKeychainRef constructs a keychain://service/account SecretRef.
func FormatKeychainRef(service, account string) (SecretRef, error) {
	ref := SecretRef("keychain://" + service + "/" + account)
	if err := ref.Validate(); err != nil {
		return "", err
	}
	return ref, nil
}

// Resolver resolves SecretRef values and registers every resolved literal with
// internal/secrets so it is masked at every persistence, log, and UI boundary.
type Resolver struct {
	// ExecTimeout bounds exec:// and keychain:// commands. Defaults to DefaultExecTimeout (5s).
	ExecTimeout time.Duration
	// MaxOutputBytes bounds bytes read from file://, exec://, or keychain://. Defaults to MaxExecOutputBytes (64 KiB).
	MaxOutputBytes int
	// LookupEnv overrides os.LookupEnv when non-nil (intended for tests).
	LookupEnv func(string) (string, bool)
	// BaseEnv overrides the sanitized child env for exec:// when non-nil (intended for tests).
	BaseEnv []string
}

// NewResolver returns a Resolver with default timeouts and caps.
func NewResolver() *Resolver {
	return &Resolver{
		ExecTimeout:    DefaultExecTimeout,
		MaxOutputBytes: MaxExecOutputBytes,
	}
}

// ResolveSecret resolves a raw secret_ref string. Its signature matches
// authority.Authority.ResolveSecret.
func (r *Resolver) ResolveSecret(ctx context.Context, ref string) (string, error) {
	return r.Resolve(ctx, SecretRef(ref))
}

// Resolve resolves ref and registers the resulting secret with secrets.RegisterLiteral.
func (r *Resolver) Resolve(ctx context.Context, ref SecretRef) (string, error) {
	if r == nil {
		r = NewResolver()
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s := strings.TrimSpace(string(ref))
	kind, err := ref.Kind()
	if err != nil {
		return "", err
	}
	var val string
	switch kind {
	case SecretRefEmpty:
		return "", errors.New("secret_ref is empty")
	case SecretRefEnv:
		varName, _ := parseEnvRef(s)
		val, err = r.resolveEnv(varName)
	case SecretRefFile:
		path, _ := parseFileRef(s)
		val, err = r.resolveFile(path)
	case SecretRefExec:
		argv, _ := parseExecRef(s)
		val, err = r.runFixedArgv(ctx, argv, s)
	case SecretRefKeychain:
		service, account, _ := parseKeychainRef(s)
		val, err = r.resolveKeychain(ctx, service, account)
	default:
		return "", fmt.Errorf("unsupported secret_ref kind %q", kind)
	}
	if err != nil {
		return "", err
	}
	if err := registerResolvedSecret(val); err != nil {
		return "", fmt.Errorf("register resolved secret: %w", err)
	}
	return val, nil
}

// registerResolvedSecret registers every resolved secret with the process-wide
// masker in a single call site so signature changes in internal/secrets are
// isolated here.
func registerResolvedSecret(value string) error {
	// RegisterLiteral refuses values too short to mask without corrupting
	// unrelated output. A secret we cannot mask must not be used at all.
	if !secrets.RegisterLiteral(value) {
		return errors.New("the resolved value is too short to be masked safely (minimum 6 bytes); use a longer secret")
	}
	return nil
}

func (r *Resolver) resolveEnv(varName string) (string, error) {
	lookup := r.LookupEnv
	if lookup == nil {
		lookup = os.LookupEnv
	}
	val, ok := lookup(varName)
	if !ok {
		return "", fmt.Errorf("env://%s: environment variable %s is not set; export %s or change this secret_ref to file://, exec://, or keychain://", varName, varName, varName)
	}
	if val == "" {
		return "", fmt.Errorf("env://%s: environment variable %s is set but empty; set a non-empty value", varName, varName)
	}
	return val, nil
}

func (r *Resolver) resolveFile(path string) (string, error) {
	if err := checkSecretFilePerm(path); err != nil {
		return "", fmt.Errorf("file://%s: %w", path, err)
	}
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("file://%s: open secret file: %w", path, err)
	}
	defer f.Close()

	limit := r.maxOutputBytes()
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return "", fmt.Errorf("file://%s: read secret file: %w", path, err)
	}
	if len(data) > limit {
		return "", fmt.Errorf("file://%s: secret file exceeds %d KiB cap", path, limit>>10)
	}
	val := strings.TrimRight(string(data), "\r\n")
	if val == "" {
		return "", fmt.Errorf("file://%s: secret file is empty; write the secret value to %s", path, path)
	}
	return val, nil
}

func (r *Resolver) runFixedArgv(ctx context.Context, argv []string, label string) (string, error) {
	timeout := r.ExecTimeout
	if timeout <= 0 {
		timeout = DefaultExecTimeout
	}
	limit := r.maxOutputBytes()

	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(execCtx, argv[0], argv[1:]...)
	configureExecCmd(cmd)
	cmd.Stdin = strings.NewReader("")
	if r.BaseEnv != nil {
		cmd.Env = append([]string(nil), r.BaseEnv...)
	} else {
		cmd.Env = sanitizedExecEnv()
	}

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return "", fmt.Errorf("exec secret helper %s: stdout pipe: %w", argv[0], err)
	}
	stderrBuf := &limitedBuffer{limit: maxExecStderrBytes}
	cmd.Stderr = stderrBuf

	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("exec secret helper %s: start failed: %w", argv[0], err)
	}

	outBytes, readErr := io.ReadAll(io.LimitReader(stdoutPipe, int64(limit)+1))
	exceeded := len(outBytes) > limit
	if exceeded {
		cancel()
		_ = stdoutPipe.Close()
	}
	waitErr := cmd.Wait()

	if exceeded {
		return "", fmt.Errorf("%s: helper output exceeded %d KiB limit", label, limit>>10)
	}
	if errors.Is(execCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
		return "", fmt.Errorf("%s: helper %s timed out after %s", label, argv[0], timeout)
	}
	if ctx.Err() != nil {
		return "", fmt.Errorf("%s: cancelled: %w", label, ctx.Err())
	}
	if readErr != nil {
		return "", fmt.Errorf("%s: read stdout: %w", label, readErr)
	}
	if waitErr != nil {
		stderrMsg := strings.TrimSpace(secrets.Mask(termui.SanitizeLine(stderrBuf.String())))
		if stderrMsg != "" {
			return "", fmt.Errorf("%s: helper %s failed (%v): %s", label, argv[0], waitErr, stderrMsg)
		}
		return "", fmt.Errorf("%s: helper %s failed: %w", label, argv[0], waitErr)
	}

	val := strings.TrimRight(string(outBytes), "\r\n")
	if val == "" {
		return "", fmt.Errorf("%s: helper %s produced empty output", label, argv[0])
	}
	return val, nil
}

func (r *Resolver) maxOutputBytes() int {
	if r.MaxOutputBytes > 0 {
		return r.MaxOutputBytes
	}
	return MaxExecOutputBytes
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.limit - l.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			l.buf.Write(p[:rem])
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil
}

func (l *limitedBuffer) String() string {
	return l.buf.String()
}

func parseEnvRef(s string) (string, error) {
	rest, ok := strings.CutPrefix(s, "env://")
	if !ok {
		return "", errors.New("not an env:// secret_ref")
	}
	if !isValidEnvVarName(rest) {
		return "", fmt.Errorf("invalid env:// secret_ref %q; expected env://VAR_NAME matching [A-Za-z_][A-Za-z0-9_]*", s)
	}
	return rest, nil
}

func parseFileRef(s string) (string, error) {
	rest, ok := strings.CutPrefix(s, "file://")
	if !ok {
		return "", errors.New("not a file:// secret_ref")
	}
	if rest == "" || !strings.HasPrefix(rest, "/") {
		return "", errors.New("file:// secret_ref must use an absolute path with three slashes (for example file:///home/user/.cvkeharness/secrets/api_key)")
	}
	if containsControlOrNul(rest) {
		return "", errors.New("file:// secret_ref must not contain control characters")
	}
	if strings.ContainsAny(rest, "?#") {
		return "", errors.New("file:// secret_ref must not contain query or fragment characters")
	}
	if hasDotDotSegment(rest) {
		return "", errors.New("file:// secret_ref must not contain '..' path segments; use a clean absolute path")
	}
	p, err := uriPathToOSPath(rest)
	if err != nil {
		return "", fmt.Errorf("file:// secret_ref: %w", err)
	}
	return p, nil
}

func parseExecRef(s string) ([]string, error) {
	rest, ok := strings.CutPrefix(s, "exec://")
	if !ok {
		return nil, errors.New("not an exec:// secret_ref")
	}
	if containsControlOrNul(rest) {
		return nil, errors.New("exec:// secret_ref must not contain control characters")
	}
	if strings.ContainsRune(rest, '#') {
		return nil, errors.New("exec:// secret_ref must not contain a '#' fragment")
	}
	rawPath, rawQuery, hasQuery := strings.Cut(rest, "?")
	if rawPath == "" || !strings.HasPrefix(rawPath, "/") {
		return nil, errors.New("exec:// secret_ref must use an absolute executable path with three slashes (for example exec:///usr/local/bin/helper?arg=get)")
	}
	decodedPath, err := url.PathUnescape(rawPath)
	if err != nil {
		return nil, fmt.Errorf("exec:// secret_ref has invalid percent-encoding in path: %w", err)
	}
	if containsControlOrNul(decodedPath) {
		return nil, errors.New("exec:// executable path must not contain control characters")
	}
	if hasDotDotSegment(decodedPath) {
		return nil, errors.New("exec:// executable path must not contain '..' segments; use a clean absolute path")
	}
	exePath, err := uriPathToOSPath(decodedPath)
	if err != nil {
		return nil, fmt.Errorf("exec:// secret_ref: %w", err)
	}
	argv := []string{exePath}
	if hasQuery && rawQuery != "" {
		for _, pair := range strings.Split(rawQuery, "&") {
			if pair == "" {
				return nil, errors.New("exec:// secret_ref has an empty query parameter; encode each argument as arg=<value>")
			}
			k, v, hasEq := strings.Cut(pair, "=")
			if !hasEq || k != "arg" {
				return nil, fmt.Errorf("exec:// secret_ref only accepts repeated 'arg=<value>' query parameters (found %q)", k)
			}
			decodedArg, err := url.QueryUnescape(v)
			if err != nil {
				return nil, fmt.Errorf("exec:// secret_ref has invalid percent-encoding in arg: %w", err)
			}
			if strings.ContainsRune(decodedArg, '\x00') {
				return nil, errors.New("exec:// argument must not contain NUL bytes")
			}
			argv = append(argv, decodedArg)
		}
	}
	return argv, nil
}

func parseKeychainRef(s string) (service, account string, err error) {
	rest, ok := strings.CutPrefix(s, "keychain://")
	if !ok {
		return "", "", errors.New("not a keychain:// secret_ref")
	}
	if containsControlOrNul(rest) {
		return "", "", errors.New("keychain:// secret_ref must not contain control characters")
	}
	svc, acct, found := strings.Cut(rest, "/")
	if !found || svc == "" || acct == "" {
		return "", "", errors.New("keychain:// secret_ref must have the form keychain://service/account with non-empty service and account")
	}
	return svc, acct, nil
}

func uriPathToOSPath(uriPath string) (string, error) {
	if uriPath == "/" {
		return "", errors.New("path must name a file, not the filesystem root")
	}
	// On Windows, RFC 8089 file:///C:/foo maps to C:\foo.
	if runtime.GOOS == "windows" {
		if len(uriPath) >= 3 && uriPath[0] == '/' && isASCIIAlpha(uriPath[1]) && uriPath[2] == ':' {
			osPath := filepath.FromSlash(uriPath[1:])
			if !filepath.IsAbs(osPath) {
				return "", fmt.Errorf("path %q must be absolute", osPath)
			}
			return filepath.Clean(osPath), nil
		}
		return "", errors.New("path must be an absolute Windows drive path (for example /C:/Users/name/.cvkeharness/secrets/key)")
	}
	osPath := filepath.Clean(filepath.FromSlash(uriPath))
	if !filepath.IsAbs(osPath) {
		return "", fmt.Errorf("path %q must be absolute", osPath)
	}
	return osPath, nil
}

func escapeURIPath(slashPath string) string {
	parts := strings.Split(slashPath, "/")
	for i, part := range parts {
		if i == 1 && len(part) == 2 && isASCIIAlpha(part[0]) && part[1] == ':' {
			// Keep Windows drive letter unescaped (C:).
			continue
		}
		parts[i] = url.PathEscape(part)
	}
	return strings.Join(parts, "/")
}

func hasDotDotSegment(slashPath string) bool {
	for _, seg := range strings.Split(slashPath, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func containsControlOrNul(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isSafeSchemeToken(s string) bool {
	if s == "" || !isASCIIAlpha(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !isASCIIAlpha(c) && (c < '0' || c > '9') && c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}
