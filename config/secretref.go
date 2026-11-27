package config

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/secrets"
)

const (
	// DefaultExecTimeout bounds exec:// and keychain:// secret resolution.
	DefaultExecTimeout = 5 * time.Second
	// MaxExecOutputBytes caps stdout read from exec:// and keychain:// helpers
	// (64 KiB). More output is an error, not a truncated secret.
	MaxExecOutputBytes = 64 << 10
	// MaxSecretFileBytes caps bytes read from file:// secrets (64 KiB).
	MaxSecretFileBytes = 64 << 10
)

// credentialsRoot is where the systemd system manager places per-service
// credential directories ($CREDENTIALS_DIRECTORY). A test seam.
var credentialsRoot = "/run/credentials"

// userCredentialsRoot is where a systemd user manager places them: below
// its runtime directory, /run/user/<uid>/credentials/<unit> (also
// $CREDENTIALS_DIRECTORY, %d in the unit). It is derived from the
// effective uid, never from $XDG_RUNTIME_DIR. A test seam.
var userCredentialsRoot = func() string {
	return filepath.Join("/run/user", strconv.Itoa(os.Geteuid()), "credentials")
}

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
//     from child process environments, including exec:// helpers, and
//     forbidden in env_passthrough).
//   - file:///abs/path (Unix): read from a real (non-symlink, single-link) regular
//     file owned by you with mode 0600 or 0400, in directories that pass the
//     ancestor trust rule (see trust.go). Inside the service's systemd
//     credentials directory ($CREDENTIALS_DIRECTORY under /run/credentials/
//     for a system unit or /run/user/<uid>/credentials/ for a user unit, as
//     LoadCredential= creates it) root-owned 0400/0440 files are accepted.
//     Trailing CR/LF is trimmed.
//   - exec:///abs/path[?arg=<url-encoded>&arg=<url-encoded>...]: run an
//     operator-authored fixed argv directly, without a shell or variable
//     interpolation. See Resolver for the launch rules.
//   - keychain://service/account: read a generic password from the macOS
//     Keychain via fixed-argv /usr/bin/security (macOS only).
//
// Plaintext values are rejected during validation without echoing the value,
// and so are exec:// arguments that look like inline credentials.
type SecretRef string

// IsZero reports whether r is unset or whitespace-only.
func (r SecretRef) IsZero() bool {
	return strings.TrimSpace(string(r)) == ""
}

// String returns SafeDisplay, so formatting a SecretRef with %s or %v never
// prints an exec:// argument. Use string(r) for the raw reference.
func (r SecretRef) String() string {
	return r.SafeDisplay()
}

// SafeDisplay returns reference metadata that is safe to show an operator:
// env://NAME, file:///path, keychain://service/account, or for exec:// the
// helper's base name and how many arguments were hidden (arguments may carry
// opaque tokens). Invalid or plaintext values render as "REDACTED".
func (r SecretRef) SafeDisplay() string {
	s := strings.TrimSpace(string(r))
	if s == "" {
		return ""
	}
	kind, err := r.Kind()
	if err != nil {
		return "REDACTED"
	}
	if kind != SecretRefExec {
		return s
	}
	argv, _ := parseExecRef(s)
	display := "exec://.../" + filepath.Base(argv[0])
	switch n := len(argv) - 1; n {
	case 0:
	case 1:
		display += " [1 argument hidden]"
	default:
		display += fmt.Sprintf(" [%d arguments hidden]", n)
	}
	return display
}

var errPlaintextSecret = errors.New("inline plaintext secret is not allowed; put the value in a 0600 file and reference it as file:///abs/path, or use env://VAR")

// Kind parses the scheme of r and validates its syntax.
func (r SecretRef) Kind() (SecretRefKind, error) {
	s := strings.TrimSpace(string(r))
	if s == "" {
		return SecretRefEmpty, nil
	}
	scheme, _, hasScheme := strings.Cut(s, "://")
	if !hasScheme {
		return "", errPlaintextSecret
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
		if !isSafeSchemeToken(scheme) || len(scheme) > 32 {
			return "", errPlaintextSecret
		}
		return "", errors.New("unsupported secret_ref scheme; use env://VAR, a 0600 file referenced as file:///abs/path, exec://, or keychain://")
	}
}

// Validate checks that r is either empty or a syntactically valid secret_ref.
func (r SecretRef) Validate() error {
	_, err := r.Kind()
	return err
}

// envVar returns the environment variable name if r is a valid env:// reference.
func (r SecretRef) envVar() (string, bool) {
	v, err := parseEnvRef(strings.TrimSpace(string(r)))
	if err != nil {
		return "", false
	}
	return v, true
}

// formatFileRef constructs a file:///abs/path SecretRef from an absolute path.
func formatFileRef(absPath string) (SecretRef, error) {
	if absPath == "" {
		return "", errors.New("file:// path must not be empty")
	}
	if containsControlOrNul(absPath) {
		return "", errors.New("file:// path must not contain control characters")
	}
	if !filepath.IsAbs(absPath) {
		return "", errors.New("file:// path must be absolute")
	}
	slash := filepath.ToSlash(filepath.Clean(absPath))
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

// formatExecRef constructs an exec:// SecretRef for a fixed argv slice.
// argv[0] must be an absolute path.
func formatExecRef(argv []string) (SecretRef, error) {
	if len(argv) == 0 || argv[0] == "" || !filepath.IsAbs(argv[0]) {
		return "", errors.New("exec:// requires an absolute executable path in argv[0]")
	}
	if containsControlOrNul(argv[0]) {
		return "", errors.New("exec:// argv[0] must not contain control characters")
	}
	slash := filepath.ToSlash(filepath.Clean(argv[0]))
	if !strings.HasPrefix(slash, "/") {
		slash = "/" + slash
	}
	var b strings.Builder
	b.WriteString("exec://")
	b.WriteString(escapeURIPath(slash))
	for i, arg := range argv[1:] {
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

// Resolver resolves SecretRef values and registers every resolved literal
// with internal/secrets so it is masked at every persistence, log, and UI
// boundary. Create it with Config.SecretResolver so exec:// helpers run
// without the config's env:// variables.
//
// exec:// and keychain:// helpers are launched as follows:
//
//   - argv[0] is resolved with proc.Resolve and must earn a trust verdict:
//     SystemOwned (root-owned, in root-owned directories nobody else can
//     write), or a regular file owned by you or root, not group/other-
//     writable, whose every directory passes the ancestor trust rule. The
//     resolved real path is what runs. Windows has no verdict and refuses.
//   - The environment is built by proc.Env (Tier B, no passthrough): a
//     fixed trusted PATH, a private TMPDIR, HOME/USER from the user
//     database, locale variables — minus every variable named by the
//     config's env:// references.
//   - The working directory is "/" (the private TMPDIR on Windows), never
//     the caller's.
//   - proc.Run enforces a 5 s timeout, kills the whole process group, caps
//     stdout at 64 KiB (more is an error) and discards stderr, which is
//     never echoed: errors say "run it manually to see its output".
type Resolver struct {
	ready bool
	scrub []string

	// Test seams.
	lookupEnv func(string) (string, bool)
	timeout   time.Duration
	extraEnv  []string
}

// WithExecTimeout returns a copy of r whose exec:// and keychain:// helpers
// may run for d instead of DefaultExecTimeout (d <= 0 keeps the default).
// Tests use it so a loaded machine cannot turn a slow helper start into a
// timeout.
func (r *Resolver) WithExecTimeout(d time.Duration) *Resolver {
	c := *r
	c.timeout = d
	return &c
}

// SecretResolver returns a Resolver whose helpers never receive the
// variables named by c's env:// references.
func (c *Config) SecretResolver() *Resolver {
	return &Resolver{ready: true, scrub: c.ReferencedEnvVars()}
}

// ResolveSecret resolves a raw secret_ref string. Its signature matches
// authority.Authority.ResolveSecret.
func (r *Resolver) ResolveSecret(ctx context.Context, ref string) (string, error) {
	return r.Resolve(ctx, SecretRef(ref))
}

// Resolve resolves ref and registers the resulting secret with secrets.RegisterLiteral.
func (r *Resolver) Resolve(ctx context.Context, ref SecretRef) (string, error) {
	if r == nil || !r.ready {
		return "", errors.New("secret resolver is not initialized; create it with Config.SecretResolver")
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
		val, err = r.runHelper(ctx, argv, "exec:// helper "+argv[0])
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

func (r *Resolver) lookup(name string) (string, bool) {
	if r.lookupEnv != nil {
		return r.lookupEnv(name)
	}
	return os.LookupEnv(name)
}

func (r *Resolver) resolveEnv(varName string) (string, error) {
	val, ok := r.lookup(varName)
	if !ok {
		return "", fmt.Errorf("env://%s: environment variable %s is not set; export %s or change this secret_ref to file://, exec://, or keychain://", varName, varName, varName)
	}
	if val == "" {
		return "", fmt.Errorf("env://%s: environment variable %s is set but empty; set a non-empty value", varName, varName)
	}
	return val, nil
}

func (r *Resolver) resolveFile(path string) (string, error) {
	if runtime.GOOS == "windows" {
		return "", errors.New("file:// secrets are unavailable on Windows because file ACLs are not verified; use env://")
	}
	f, td, err := openTrustedFile(path, "secret file")
	if err != nil {
		return "", fmt.Errorf("file://%s: %w", filepath.ToSlash(path), err)
	}
	defer td.Close()
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("file://%s: %w", filepath.ToSlash(path), err)
	}
	if err := checkSecretFileInfo(path, fi, r.inCredentialsDir(td.path)); err != nil {
		return "", fmt.Errorf("file://%s: %w", filepath.ToSlash(path), err)
	}
	data, err := readCapped(f.File, MaxSecretFileBytes, "secret file "+path)
	if err != nil {
		return "", fmt.Errorf("file://%s: %w (secrets larger than %d KiB are not supported)", filepath.ToSlash(path), err, MaxSecretFileBytes>>10)
	}
	val := strings.TrimRight(string(data), "\r\n")
	if val == "" {
		return "", fmt.Errorf("file://%s: secret file is empty; write the secret value to %s", filepath.ToSlash(path), path)
	}
	return val, nil
}

// inCredentialsDir reports whether dir (a verified real path) is this
// service's systemd credentials directory: $CREDENTIALS_DIRECTORY must be a
// clean absolute path naming a directory directly under /run/credentials/
// (system manager) or /run/user/<euid>/credentials/ (user manager), and be
// dir itself.
func (r *Resolver) inCredentialsDir(dir string) bool {
	v, ok := r.lookup("CREDENTIALS_DIRECTORY")
	if !ok || v == "" || !filepath.IsAbs(v) || filepath.Clean(v) != v || v != dir {
		return false
	}
	for _, root := range []string{credentialsRoot, userCredentialsRoot()} {
		rel, err := filepath.Rel(root, v)
		if err == nil && rel != "." && !strings.HasPrefix(rel, "..") && !strings.ContainsRune(rel, filepath.Separator) {
			return true
		}
	}
	return false
}

// runHelper runs a fixed argv secret helper under the rules documented on
// Resolver. label names the helper in errors (never its arguments).
func (r *Resolver) runHelper(ctx context.Context, argv []string, label string) (string, error) {
	resolved, err := proc.Resolve(argv[0])
	if err != nil {
		return "", fmt.Errorf("%s: not found or not executable; check the path in config.yaml", label)
	}
	if err := checkHelperTrust(resolved); err != nil {
		return "", fmt.Errorf("%s is not trusted to run: %w", label, err)
	}

	env, err := proc.Env(proc.TierB, proc.EnvOptions{Scrub: r.scrub, LookupEnv: r.lookupEnv})
	if err != nil {
		return "", fmt.Errorf("%s: build helper environment: %w (an env:// reference may name a variable the harness manages, such as PATH or HOME; store that secret in a different variable)", label, err)
	}
	defer func() { _ = env.Cleanup() }()

	timeout := r.timeout
	if timeout <= 0 {
		timeout = DefaultExecTimeout
	}
	cmd := exec.CommandContext(ctx, resolved.RealPath, argv[1:]...)
	cmd.Env = append(env.Vars, r.extraEnv...)
	cmd.Dir = helperWorkDir(env.TempDir)
	res, err := proc.Run(ctx, proc.Options{
		Tier:      proc.TierB,
		Timeout:   timeout,
		StdoutCap: MaxExecOutputBytes,
		StderrCap: 1, // stderr is never shown; keep nothing
	}, cmd)
	if err != nil {
		return "", fmt.Errorf("%s: could not start: %v", label, err)
	}
	switch {
	case res.TimedOut:
		return "", fmt.Errorf("%s timed out after %s; make sure it does not wait for input, and run it manually to see what it is doing", label, timeout)
	case res.Canceled:
		return "", fmt.Errorf("%s: cancelled: %w", label, ctx.Err())
	case res.StdoutTruncated:
		return "", fmt.Errorf("%s printed more than %d KiB; a secret helper must print only the secret", label, MaxExecOutputBytes>>10)
	}
	if code := res.ExitCode(); code != 0 {
		if code < 0 {
			return "", fmt.Errorf("%s was killed before it finished; run it manually to see its output", label)
		}
		return "", fmt.Errorf("%s exited with status %d; run it manually to see its output", label, code)
	}
	if stageErr := res.Stages[len(res.Stages)-1].Err; stageErr != nil {
		if errors.Is(stageErr, exec.ErrWaitDelay) {
			return "", fmt.Errorf("%s left a background process holding its output open; the helper must exit after printing the secret", label)
		}
		return "", fmt.Errorf("%s failed: %v", label, stageErr)
	}
	val := strings.TrimRight(string(res.Stdout), "\r\n")
	if val == "" {
		return "", fmt.Errorf("%s printed nothing; it must print the secret on stdout", label)
	}
	return val, nil
}

// checkHelperTrust establishes that nobody but root or the operator can
// have planted or can replace the helper that is about to run.
func checkHelperTrust(res proc.Resolved) error {
	if res.SystemOwned {
		return nil
	}
	td, err := openTrustedDir(filepath.Dir(res.RealPath))
	if err != nil {
		return fmt.Errorf("its directory failed verification: %w", err)
	}
	defer td.Close()
	if ownershipChecks {
		if err := checkAncestorDir(td.path, td.info); err != nil {
			return err
		}
	}
	fi, err := td.Lstat(filepath.Base(res.RealPath))
	if err != nil {
		return err
	}
	if err := checkHelperFile(res.RealPath, fi); err != nil {
		return fmt.Errorf("%w; helpers must be root-owned system binaries, or owned by you in directories only you or root can write", err)
	}
	return nil
}

func helperWorkDir(tempDir string) string {
	if runtime.GOOS == "windows" {
		return tempDir
	}
	return "/"
}

func parseEnvRef(s string) (string, error) {
	rest, ok := strings.CutPrefix(s, "env://")
	if !ok {
		return "", errors.New("not an env:// secret_ref")
	}
	if !isValidEnvVarName(rest) {
		return "", errors.New("invalid env:// secret_ref; expected env://VAR_NAME where VAR_NAME matches [A-Za-z_][A-Za-z0-9_]*")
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
		return nil, errors.New("exec:// secret_ref has invalid percent-encoding in its path")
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
		for i, pair := range strings.Split(rawQuery, "&") {
			if pair == "" {
				return nil, errors.New("exec:// secret_ref has an empty query parameter; encode each argument as arg=<value>")
			}
			k, v, hasEq := strings.Cut(pair, "=")
			if !hasEq || k != "arg" {
				return nil, fmt.Errorf("exec:// secret_ref parameter %d is not of the form arg=<value>; only repeated 'arg=<value>' parameters are accepted", i+1)
			}
			decodedArg, err := url.QueryUnescape(v)
			if err != nil {
				return nil, fmt.Errorf("exec:// secret_ref argument %d has invalid percent-encoding", i+1)
			}
			if strings.ContainsRune(decodedArg, '\x00') {
				return nil, fmt.Errorf("exec:// argument %d must not contain NUL bytes", i+1)
			}
			argv = append(argv, decodedArg)
		}
	}
	for i, arg := range argv {
		if secrets.PolicyTrigger(arg) {
			what := fmt.Sprintf("argument %d", i)
			if i == 0 {
				what = "executable path"
			}
			return nil, fmt.Errorf("exec:// %s looks like an inline credential; config.yaml must not hold secrets — let the helper read the credential from its own store", what)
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
	if secrets.PolicyTrigger(svc) || secrets.PolicyTrigger(acct) {
		return "", "", errors.New("keychain:// service or account looks like an inline credential; name the Keychain item instead")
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
				return "", errors.New("path must be absolute")
			}
			return filepath.Clean(osPath), nil
		}
		return "", errors.New("path must be an absolute Windows drive path (for example /C:/Users/name/.cvkeharness/secrets/key)")
	}
	osPath := filepath.Clean(filepath.FromSlash(uriPath))
	if !filepath.IsAbs(osPath) {
		return "", errors.New("path must be absolute")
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
