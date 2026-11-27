package recovery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/glebenator/cvkeharness/internal/proc"
	"github.com/glebenator/cvkeharness/internal/secrets"
)

// NGINXService is operator configuration, never supplied by a model. The
// adapter manages an already-running NGINX master started as
// `binary -p prefix -c config_path`, whose configuration passes the grammar
// in nginx_config.go (production reverse proxies and static sites; no
// modules or embedded code). A fixed health location must expose
// X-Cvke-Worker: $pid.
//
// The directory lists say where the configuration may point NGINX. The
// engine never reads or writes anything in them:
//   - certificate_directories: certificates, keys, password and htpasswd
//     files outside the prefix, e.g. /etc/letsencrypt/live (read by NGINX).
//   - content_directories: document roots for root/alias.
//   - log_directories: access/error log directories, under /var/log.
//   - upstream_sockets: exact unix sockets proxy_pass/fastcgi_pass/upstream
//     servers may use; container engine sockets are always refused.
//
// Each reference is also resolved through symlinks when a plan is prepared
// and again before nginx -t and reload (see resolveReference): it must stay
// inside the resolved directories of its list, every directory from there
// down must be owned by root or the executor and not group- or
// world-writable, and certificate files must not be group- or
// world-writable. Let's Encrypt's live/ entries are symlinks into
// archive/, so list both (or /etc/letsencrypt itself).
//
// trusted_owners names up to 8 further accounts (user names or numeric
// uids) that may own the directories of upstream_sockets and
// content_directories, for the common setups where the web or application
// user owns them: php-fpm's /run/php is owned by www-data, a deploy user
// owns /srv/www. Such an owner can rename or replace entries in its
// directories, so list only accounts whose sockets and content NGINX is
// meant to serve. It never applies to certificate or log directories, and
// a group- or world-writable directory is still refused. Names are looked
// up each time a plan is prepared and verified (a uid always resolves; a
// name the host cannot resolve refuses the reference).
type NGINXService struct {
	ResourceLimits NGINXResourceLimits `json:"resource_limits,omitzero" yaml:"resource_limits,omitempty"`
	Name           string              `json:"name" yaml:"name"`
	Binary         string              `json:"binary" yaml:"binary"`
	ConfigPath     string              `json:"config_path" yaml:"config_path"`
	Prefix         string              `json:"prefix" yaml:"prefix"`
	PIDFile        string              `json:"pid_file" yaml:"pid_file"`
	HealthURL      string              `json:"health_url" yaml:"health_url"`
	HealthStatus   int                 `json:"health_status" yaml:"health_status"`
	HealthSHA256   string              `json:"health_sha256" yaml:"health_sha256"`
	TimeoutSeconds int                 `json:"timeout_seconds" yaml:"timeout_seconds"`

	CertificateDirectories []string `json:"certificate_directories,omitempty" yaml:"certificate_directories,omitempty"`
	ContentDirectories     []string `json:"content_directories,omitempty" yaml:"content_directories,omitempty"`
	LogDirectories         []string `json:"log_directories,omitempty" yaml:"log_directories,omitempty"`
	UpstreamSockets        []string `json:"upstream_sockets,omitempty" yaml:"upstream_sockets,omitempty"`
	TrustedOwners          []string `json:"trusted_owners,omitempty" yaml:"trusted_owners,omitempty"`
}

// same compares two service configurations as they are bound into plans
// (nil and empty lists are the same configuration).
func (s NGINXService) same(o NGINXService) bool {
	a, errA := json.Marshal(s)
	b, errB := json.Marshal(o)
	return errA == nil && errB == nil && bytes.Equal(a, b)
}

type ServiceProcess struct {
	PID   int    `json:"pid"`
	Start string `json:"start"`
	Boot  string `json:"boot"`
}

type ServicePlan struct {
	Resources   NGINXResources     `json:"resources,omitzero"`
	Adapter     string             `json:"adapter"`
	Config      NGINXService       `json:"config"`
	Binary      Fingerprint        `json:"binary"`
	Master      ServiceProcess     `json:"master"`
	Directories []ServiceDirectory `json:"directories"`
	Includes    []ServiceInclude   `json:"includes,omitempty"`
	// References are the resolved certificate, content, log and socket
	// references of both configs, rechecked before validation and reload.
	References []ServiceReference `json:"references,omitempty"`
}

type ServiceDirectory struct {
	Path   string `json:"path"`
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

var nginxTempDirectories = []string{"client_body_temp_path", "proxy_temp_path", "fastcgi_temp_path", "uwsgi_temp_path", "scgi_temp_path"}

func (e *Engine) Services() []NGINXService {
	out := make([]NGINXService, 0, len(e.services))
	for _, s := range e.services {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (e *Engine) checkServiceScope(path, selected string) error {
	for _, h := range e.fleet.Hosts {
		if path == h.SSHBinary {
			return fmt.Errorf("fleet transport executable is protected")
		}
	}
	for _, s := range e.sshServices {
		for _, protected := range []string{s.Binary, s.SessionBinary, s.PIDFile, s.HostKeyPath, s.AuthorizedKeysPath} {
			if path == protected {
				return fmt.Errorf("managed SSH executable, identity and authentication assets are protected")
			}
		}
		if path == s.ConfigPath && selected != "ssh:"+s.Name {
			return fmt.Errorf("managed SSH config requires its guarded transaction")
		}
	}
	for _, service := range e.services {
		if path == service.Binary || path == service.PIDFile {
			return fmt.Errorf("service executable and PID file are protected")
		}
		if path == service.ConfigPath && selected != service.Name {
			return fmt.Errorf("configured service file requires its typed service transaction")
		}
	}
	return nil
}

func (s NGINXService) validate() error {
	if err := s.ResourceLimits.effective().validate(); err != nil {
		return err
	}
	if len(s.Name) == 0 || len(s.Name) > 64 || strings.Trim(s.Name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") != "" {
		return fmt.Errorf("invalid service name")
	}
	for _, p := range []string{s.Binary, s.ConfigPath, s.Prefix, s.PIDFile} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsAny(p, " \t\r\n\x00;$") {
			return fmt.Errorf("service paths must be clean absolute paths without whitespace or expansion")
		}
	}
	if s.Prefix == "/" || !within(s.ConfigPath, s.Prefix) || !within(s.PIDFile, s.Prefix) || s.ConfigPath == s.PIDFile {
		return fmt.Errorf("config and distinct PID file must be under a dedicated service prefix")
	}
	u, err := url.Parse(s.HealthURL)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || u.Path == "" {
		return fmt.Errorf("health URL must be a literal http://127.0.0.1:port/path without credentials or query")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1024 || port > 65535 || s.HealthStatus < 200 || s.HealthStatus > 299 || len(s.HealthSHA256) != 64 || strings.Trim(s.HealthSHA256, "0123456789abcdef") != "" || s.TimeoutSeconds < 1 || s.TimeoutSeconds > 30 {
		return fmt.Errorf("invalid service health port/status/hash or timeout (1..30 seconds)")
	}
	return s.validateReferences()
}

// validateReferences checks the operator's NGINX reference lists. They are
// trusted configuration, but never so wide that the grammar's containment
// checks would admit a protected location: no list may overlap a private
// key, privilege file or engine socket (certificate_directories may sit in
// /etc/letsencrypt, which exists to be referenced), document roots may not
// overlap the prefix, certificates or logs, and logs live under /var/log,
// away from anything NGINX parses as configuration.
func (s NGINXService) validateReferences() error {
	if recoveryProtected.Overlaps(s.Prefix) || hasCredentialComponent(s.Prefix) {
		return fmt.Errorf("service prefix overlaps a protected location")
	}
	lists := [][]string{s.CertificateDirectories, s.ContentDirectories, s.LogDirectories, s.UpstreamSockets}
	for _, list := range lists {
		if len(list) > 16 {
			return fmt.Errorf("at most 16 entries per NGINX reference list")
		}
		for _, p := range list {
			if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" || strings.ContainsAny(p, " \t\r\n\x00;$*?[]{}\"'\\#") {
				return fmt.Errorf("NGINX reference entries must be clean absolute paths without whitespace, quotes, variables or globs")
			}
			if hasCredentialComponent(p) {
				return fmt.Errorf("NGINX reference %s is inside a credential store", p)
			}
		}
	}
	overlaps := func(a, b string) bool {
		a, b = secrets.PathKey(a), secrets.PathKey(b)
		return within(a, b) || within(b, a)
	}
	for _, d := range s.CertificateDirectories {
		if !within(secrets.PathKey(d), "/etc/letsencrypt") && recoveryProtected.Overlaps(d) {
			return fmt.Errorf("certificate directory %s overlaps a protected location", d)
		}
	}
	for _, d := range s.ContentDirectories {
		if recoveryProtected.Overlaps(d) || overlaps(d, s.Prefix) {
			return fmt.Errorf("content directory %s overlaps a protected location or the service prefix", d)
		}
		for _, other := range append(slices.Clone(s.CertificateDirectories), s.LogDirectories...) {
			if overlaps(d, other) {
				return fmt.Errorf("content directory %s overlaps a certificate or log directory", d)
			}
		}
		key := secrets.PathKey(d)
		if within(key, "/etc") || within(key, "/root") {
			return fmt.Errorf("content directory %s would expose system configuration", d)
		}
		for _, system := range []string{"/etc", "/root", "/home", "/users", "/usr", "/var", "/proc", "/sys", "/dev", "/boot"} {
			if within(system, key) {
				return fmt.Errorf("content directory %s would expose %s", d, system)
			}
		}
	}
	for _, d := range s.LogDirectories {
		if key := secrets.PathKey(d); key == "/var/log" || !within(key, "/var/log") || overlaps(d, s.Prefix) {
			return fmt.Errorf("log directory %s must be a directory under /var/log, outside the service prefix", d)
		}
	}
	for _, p := range s.UpstreamSockets {
		if engineSocket(p) {
			return fmt.Errorf("upstream socket %s is a container engine socket", p)
		}
	}
	if len(s.TrustedOwners) > 8 {
		return fmt.Errorf("at most 8 trusted_owners")
	}
	for i, o := range s.TrustedOwners {
		if !trustedOwnerName.MatchString(o) {
			return fmt.Errorf("trusted_owners entry %q must be a user name or a numeric uid", o)
		}
		if slices.Contains(s.TrustedOwners[:i], o) {
			return fmt.Errorf("trusted_owners lists %s twice", o)
		}
	}
	return nil
}

// trustedOwnerName is a POSIX-style user name or a decimal uid.
var trustedOwnerName = regexp.MustCompile(`^([a-z_][a-z0-9_.-]{0,31}\$?|[0-9]{1,10})$`)

// engineSocket recognizes container engine API sockets, which grant root on
// the host to whoever can write to them.
func engineSocket(p string) bool {
	if _, ok := recoveryProtected.Contains(p); ok {
		return true
	}
	key := secrets.PathKey(p)
	for _, part := range strings.Split(key, "/") {
		switch strings.TrimSuffix(part, ".sock") {
		case "docker", "dockerd", "containerd", "podman", "crio", "cri-dockerd", "buildkit", "buildkitd", "dockershim", "k3s", "rke2", ".colima", ".orbstack", ".lima", ".docker", ".rd":
			return true
		}
	}
	return false
}

func serviceBinary(s NGINXService) (Fingerprint, error) {
	p, err := parentFor(s.Binary)
	if err != nil {
		return Fingerprint{}, err
	}
	defer p.Close()
	f, _, err := readRegular(p, filepath.Base(s.Binary), 64<<20)
	if err != nil {
		return f, err
	}
	if !f.Exists || f.Mode&0111 == 0 || f.Mode&0022 != 0 {
		return f, fmt.Errorf("service executable must be regular, executable and not group/world writable")
	}
	return f, nil
}

func (e *Engine) prepareService(name string, op Operation, original, candidates [][]byte) (*ServicePlan, error) {
	s, ok := e.services[name]
	if !ok {
		return nil, fmt.Errorf("service is not operator-configured")
	}
	if err := s.validate(); err != nil {
		return nil, err
	}
	if len(op.Plan.Entries) != 1 || op.Plan.Entries[0].Action != "replace" || op.Plan.Entries[0].Path != s.ConfigPath {
		return nil, fmt.Errorf("NGINX transaction requires exactly one replacement of the configured standalone config")
	}
	if _, err := e.checkPath(s.PIDFile); err != nil {
		return nil, err
	}
	state := filepath.Dir(e.assets)
	for _, d := range append(append(append([]string{s.Prefix}, s.CertificateDirectories...), s.ContentDirectories...), s.LogDirectories...) {
		if within(secrets.PathKey(d), secrets.PathKey(state)) || within(secrets.PathKey(state), secrets.PathKey(d)) {
			return nil, fmt.Errorf("NGINX service directories must not overlap the harness state directory")
		}
	}
	candidate, includes, err := validateNGINXChange(s, original[0], candidates[0], readNGINXInclude)
	if err != nil {
		return nil, err
	}
	b, err := serviceBinary(s)
	if err != nil {
		return nil, err
	}
	master, err := currentServiceMaster(s)
	if err != nil {
		return nil, err
	}
	refs, err := resolveReferences(s, candidate.refs)
	if err != nil {
		return nil, err
	}
	p := &ServicePlan{Adapter: "nginx-standalone-v1", Config: s, Binary: b, Master: master, Resources: candidate.Resources, Includes: includes, References: refs}
	if err := validateNGINXResourceBudget(p.Resources, s.ResourceLimits.effective()); err != nil {
		return nil, err
	}
	for _, name := range nginxTempDirectories {
		path := filepath.Join(s.Prefix, name)
		d, err := openDirectory(path)
		if err != nil {
			return nil, fmt.Errorf("service temp directory must already exist without symlinks: %w", err)
		}
		dev, ino, err := dirIdentity(d)
		d.Close()
		if err != nil || dev != op.Plan.Entries[0].ParentDevice {
			return nil, fmt.Errorf("service temp directory crosses a mount or is unavailable")
		}
		p.Directories = append(p.Directories, ServiceDirectory{Path: path, Device: dev, Inode: ino})
	}
	if err := checkServiceCapability(*p); err != nil {
		return nil, err
	}
	return p, nil
}

func (e *Engine) servicePreflight(ctx context.Context, op *Operation) error {
	p := op.Plan.Service
	if p.Adapter != "nginx-standalone-v1" || !e.services[p.Config.Name].same(p.Config) {
		return fmt.Errorf("service configuration changed or adapter is unsupported; prepare again")
	}
	if err := verifyServiceIdentity(*p); err != nil {
		return err
	}
	if err := checkServiceCapability(*p); err != nil {
		return err
	}
	if err := e.checkServiceResources(ctx, op); err != nil {
		return err
	}
	// Validation can open NGINX runtime files. It happens only under the
	// explicit service approval, with a durable record preceding execution.
	if err := e.save(ctx, op, Validating, ""); err != nil {
		return err
	}
	if err := e.checkpoint("service_validating", -1); err != nil {
		return err
	}
	validate := func() error {
		baselineCtx, cancel := context.WithTimeout(ctx, time.Duration(p.Config.TimeoutSeconds)*time.Second)
		defer cancel()
		if err := checkServiceHealth(baselineCtx, *p, nil); err != nil {
			return fmt.Errorf("baseline health failed: %w", err)
		}
		return e.validateStaged(ctx, *op)
	}
	if err := validate(); err != nil {
		return errors.Join(err, e.save(context.WithoutCancel(ctx), op, ValidationFailed, "baseline health or staged syntax validation failed; target config unchanged"))
	}
	return e.checkpoint("service_validated", -1)
}

func verifyServiceIdentity(p ServicePlan) error {
	if p.Adapter != "nginx-standalone-v1" {
		return fmt.Errorf("unsupported service adapter")
	}
	if err := p.Config.validate(); err != nil {
		return err
	}
	b, err := serviceBinary(p.Config)
	if err != nil {
		return err
	}
	if !matches(b, p.Binary, true) {
		return fmt.Errorf("service executable changed; refusing service execution")
	}
	m, err := currentServiceMaster(p.Config)
	if err != nil {
		return err
	}
	if m != p.Master {
		return fmt.Errorf("service master changed or restarted; manual service reconciliation required")
	}
	if err := verifyIncludes(p.Includes); err != nil {
		return err
	}
	if err := verifyReferences(p.Config, p.References); err != nil {
		return err
	}
	if len(p.Directories) != len(nginxTempDirectories) {
		return fmt.Errorf("missing service directory identities")
	}
	for i, expected := range p.Directories {
		if expected.Path != filepath.Join(p.Config.Prefix, nginxTempDirectories[i]) {
			return fmt.Errorf("invalid service directory binding")
		}
		d, err := openDirectory(expected.Path)
		if err != nil {
			return err
		}
		dev, ino, err := dirIdentity(d)
		d.Close()
		if err != nil || dev != expected.Device || ino != expected.Inode {
			return fmt.Errorf("service temp directory changed; refusing service execution")
		}
	}
	return nil
}

// verifyIncludes resolves every reviewed include pattern again: NGINX must
// read exactly the files, in the order and with the content, that were
// validated when the plan was prepared.
func verifyIncludes(includes []ServiceInclude) error {
	for _, inc := range includes {
		files, err := readNGINXInclude(inc.Pattern)
		if err != nil || len(files) != len(inc.Files) {
			return includeError(errors.Join(fmt.Errorf("NGINX include %s changed since review; prepare again", inc.Pattern), err))
		}
		for i, f := range files {
			if f.Path != inc.Files[i].Path || sum(f.Data) != inc.Files[i].SHA256 {
				return includeError(fmt.Errorf("NGINX include %s changed since review; prepare again", f.Path))
			}
		}
	}
	return nil
}

// ListsGlobIncludes reports whether a preview of p names files a glob
// include matched (ServiceInclude.Files of a pattern with * or ?): names
// whoever can write that directory chose, so a tool showing the plan must
// taint the session. Included content is only ever shown as a digest.
func (p *ServicePlan) ListsGlobIncludes() bool {
	return p != nil && slices.ContainsFunc(p.Includes, func(inc ServiceInclude) bool { return strings.ContainsAny(inc.Pattern, "*?") })
}

// ListsGlobIncludes reports whether m's service plan lists glob matches.
func (m Manifest) ListsGlobIncludes() bool { return m.Service.ListsGlobIncludes() }

// ListsGlobIncludes reports whether the record's manifest lists glob
// matches; a manifest that does not decode counts as listing them.
func (r OperationRecord) ListsGlobIncludes() bool {
	if len(r.Manifest) == 0 {
		return false
	}
	var m Manifest
	if err := json.Unmarshal(r.Manifest, &m); err != nil {
		return true
	}
	return m.ListsGlobIncludes()
}

// readNGINXInclude is the production nginxIncluder: it lists and reads the
// include target through the descriptor walk (no symlinks anywhere), with
// glob(3) semantics for * and ? in the file name (no leading-dot matches,
// byte-order sort). Non-ASCII names in a globbed directory are refused so
// the match never differs from the C library's byte-wise one.
func readNGINXInclude(pattern string) ([]nginxIncludedFile, error) {
	dir, base := filepath.Split(pattern)
	d, err := openDirectory(filepath.Clean(dir))
	if err != nil {
		return nil, err
	}
	defer d.Close()
	names := []string{base}
	if strings.ContainsAny(base, "*?") {
		entries, err := d.ReadDir(-1)
		if err != nil {
			return nil, err
		}
		names = nil
		for _, entry := range entries {
			name := entry.Name()
			for i := 0; i < len(name); i++ {
				if name[i] >= 0x80 {
					return nil, fmt.Errorf("include directory %s holds a non-ASCII file name", dir)
				}
				if name[i] < 0x20 || name[i] == 0x7f {
					return nil, fmt.Errorf("include directory %s holds a file name with a control character", dir)
				}
			}
			if ok, _ := path.Match(base, name); ok && !strings.HasPrefix(name, ".") {
				names = append(names, name)
			}
		}
		sort.Strings(names)
	}
	if len(names) > nginxMaxIncludeFiles {
		return nil, fmt.Errorf("include %s matches more than %d files", pattern, nginxMaxIncludeFiles)
	}
	out := make([]nginxIncludedFile, 0, len(names))
	for _, name := range names {
		f, data, err := readRegular(d, name, nginxMaxIncludeBytes)
		if err != nil {
			return nil, fmt.Errorf("include %s: %w", filepath.Join(dir, name), err)
		}
		if !f.Exists {
			return nil, fmt.Errorf("include %s does not exist", filepath.Join(dir, name))
		}
		out = append(out, nginxIncludedFile{Path: filepath.Join(dir, name), Data: data})
	}
	return out, nil
}

// validateName is the copy of a candidate config that validateStaged
// places beside the installed one.
func validateName(id string) string { return ".cvkeharness-" + id + ".validate" }

// validateStaged runs nginx -t on the reviewed candidate staged beside the
// installed config: NGINX resolves relative include, certificate and
// htpasswd paths against the directory of the -c file, so only there do
// they resolve as they will after the rename. The copy is always removed.
func (e *Engine) validateStaged(ctx context.Context, op Operation) error {
	p, en := *op.Plan.Service, op.Plan.Entries[0]
	b, err := e.artifact(op, en.Candidate, en.After.SHA256)
	if err != nil {
		return err
	}
	dir, err := e.entryParent(en)
	if err != nil {
		return err
	}
	defer dir.Close()
	name := validateName(op.ID)
	if err = writeAt(dir, name, b, Fingerprint{}); err != nil {
		return err
	}
	err = e.validateServiceConfig(ctx, p, filepath.Join(filepath.Dir(p.Config.ConfigPath), name))
	return discardStaged(dir, name, err)
}

func (e *Engine) validateServiceConfig(ctx context.Context, p ServicePlan, path string) error {
	if err := verifyServiceIdentity(p); err != nil {
		return err
	}
	// NGINX diagnostics can include raw configuration. Never return or persist
	// them, and never accumulate unbounded child output in memory.
	run := e.command(proc.TierB, time.Duration(p.Config.TimeoutSeconds)*time.Second)
	run.dir = p.Config.Prefix
	if _, err := run.run(ctx, p.Config.Binary, "-t", "-e", "stderr", "-p", p.Config.Prefix, "-c", path); err != nil {
		return fmt.Errorf("NGINX syntax validation failed (diagnostic content suppressed): %w", err)
	}
	return nil
}

func (e *Engine) reloadService(ctx context.Context, op Operation) error {
	p := *op.Plan.Service
	// Validate the actual destination again: staged validation alone is not
	// evidence that the installed file is still valid.
	if err := e.validateServiceConfig(ctx, p, p.Config.ConfigPath); err != nil {
		return err
	}
	previous, err := serviceWorkers(p.Master)
	if err != nil {
		return err
	}
	if err = signalService(p); err != nil {
		return err
	}
	if err = e.checkpoint("service_signaled", -1); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(p.Config.TimeoutSeconds)*time.Second)
	defer cancel()
	if err = checkServiceHealth(ctx, p, previous); err != nil {
		return err
	}
	return e.checkpoint("service_healthy", -1)
}

// At most one automatic repair. A caller disconnect cannot cancel the bounded
// rollback; process death still requires the provider-independent recovery CLI.
func (e *Engine) serviceFailure(ctx context.Context, op Operation, cause error) (Operation, error) {
	recoveryCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Duration(op.Plan.Service.Config.TimeoutSeconds*3+5)*time.Second)
	defer cancel()
	restored, err := e.recoverLocked(recoveryCtx, op)
	if err != nil {
		return restored, errors.Join(cause, fmt.Errorf("automatic service recovery failed: %w", err))
	}
	return restored, fmt.Errorf("service change failed; original configuration and worker health restored: %w", cause)
}

func checkServiceHealth(ctx context.Context, p ServicePlan, previous map[int]string) error {
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true, DialContext: (&net.Dialer{Timeout: time.Second}).DialContext, ResponseHeaderTimeout: time.Second, MaxResponseHeaderBytes: 16 << 10}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	successes := 0
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("service health did not verify on three fresh connections: %w", err)
		}
		good := false
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.Config.HealthURL, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err == nil {
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, (64<<10)+1))
			resp.Body.Close()
			pid, pidErr := strconv.Atoi(resp.Header.Get("X-Cvke-Worker"))
			workers, workerErr := serviceWorkers(p.Master)
			start, member := workers[pid]
			oldStart, old := previous[pid]
			good = readErr == nil && len(body) <= 64<<10 && resp.StatusCode == p.Config.HealthStatus && sum(body) == p.Config.HealthSHA256 && pidErr == nil && workerErr == nil && member && (!old || oldStart != start)
		}
		if good {
			successes++
		} else {
			successes = 0
		}
		if successes == 3 {
			return nil
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
}
