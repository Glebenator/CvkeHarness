//go:build linux || darwin

package recovery

import (
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// refLab is a temporary tree of NGINX reference locations and a service
// whose lists point at them.
type refLab struct {
	base, live, archive, content, logs, sockets, outside string
	s                                                    NGINXService
}

func newRefLab(t *testing.T) refLab {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	l := refLab{base: base}
	for _, d := range []*string{&l.live, &l.archive, &l.content, &l.logs, &l.sockets, &l.outside} {
		*d = filepath.Join(base, map[*string]string{&l.live: "le/live", &l.archive: "le/archive", &l.content: "www", &l.logs: "log", &l.sockets: "run", &l.outside: "outside"}[d])
		if err := os.MkdirAll(*d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{base, filepath.Join(base, "le")} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	l.s = testNGINXService()
	l.s.Prefix = filepath.Join(base, "prefix")
	l.s.CertificateDirectories = []string{l.live, l.archive}
	l.s.ContentDirectories = []string{l.content}
	l.s.LogDirectories = []string{l.logs}
	l.s.UpstreamSockets = []string{filepath.Join(l.sockets, "app.sock")}
	return l
}

func mustWrite(t *testing.T, p, data string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func mustLink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

// Let's Encrypt live/ holds symlinks into archive/: allowed when the target
// is inside a certificate directory. Every other escape is refused.
func TestNGINXReferencesResolveInsideTrustedTrees(t *testing.T) {
	l := newRefLab(t)
	mustWrite(t, filepath.Join(l.archive, "example.com", "fullchain1.pem"), "cert", 0o644)
	mustLink(t, "../../archive/example.com/fullchain1.pem", filepath.Join(l.live, "example.com", "fullchain.pem"))
	mustWrite(t, filepath.Join(l.content, "site", "index.html"), "x", 0o644)
	refs := []nginxRef{
		{refCertificate, filepath.Join(l.live, "example.com", "fullchain.pem")},
		{refContent, filepath.Join(l.content, "site")},
		{refLog, filepath.Join(l.logs, "access.log")}, // not created yet
		{refSocket, filepath.Join(l.sockets, "app.sock")},
	}
	got, err := resolveReferences(l.s, refs)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Fatalf("%+v", got)
	}
	for _, r := range got {
		if r.Kind == refCertificate && r.Resolved != filepath.Join(l.archive, "example.com", "fullchain1.pem") {
			t.Fatalf("certificate resolved to %s", r.Resolved)
		}
		if r.Device == 0 && r.Inode == 0 {
			t.Fatalf("no identity for %+v", r)
		}
	}
	if err = verifyReferences(l.s, got); err != nil {
		t.Fatalf("unchanged references: %v", err)
	}
	// A rotated log and a re-created socket keep their directory identity.
	mustWrite(t, filepath.Join(l.logs, "access.log"), "rotated", 0o640)
	if err = verifyReferences(l.s, got); err != nil {
		t.Fatalf("log rotation refused: %v", err)
	}
	// Renewal points live/ at a new archive file: a different reviewed file.
	if err = os.Remove(filepath.Join(l.live, "example.com", "fullchain.pem")); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(l.archive, "example.com", "fullchain2.pem"), "cert2", 0o644)
	mustLink(t, "../../archive/example.com/fullchain2.pem", filepath.Join(l.live, "example.com", "fullchain.pem"))
	if err = verifyReferences(l.s, got); err == nil || !strings.Contains(err.Error(), "changed since review") {
		t.Fatalf("swapped certificate: %v", err)
	}
}

func TestNGINXReferencesRefuseEscapesAndUntrustedTrees(t *testing.T) {
	l := newRefLab(t)
	secret := filepath.Join(l.outside, "secret")
	mustWrite(t, secret, "secret", 0o600)
	mustLink(t, secret, filepath.Join(l.live, "evil.pem"))
	mustLink(t, l.outside, filepath.Join(l.content, "site"))
	mustLink(t, secret, filepath.Join(l.logs, "access.log"))
	mustLink(t, filepath.Join(l.outside, "missing"), filepath.Join(l.logs, "dangling.log"))
	mustWrite(t, filepath.Join(l.outside, "app.sock"), "", 0o600)
	mustLink(t, filepath.Join(l.outside, "app.sock"), filepath.Join(l.sockets, "app.sock"))
	mustWrite(t, filepath.Join(l.live, "loose.pem"), "cert", 0o666)
	open := filepath.Join(l.logs, "shared")
	if err := os.Mkdir(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		ref  nginxRef
		want string
	}{
		{nginxRef{refCertificate, filepath.Join(l.live, "evil.pem")}, "resolves to"},
		{nginxRef{refContent, filepath.Join(l.content, "site")}, "resolves to"},
		{nginxRef{refLog, filepath.Join(l.logs, "access.log")}, "resolves to"},
		{nginxRef{refLog, filepath.Join(l.logs, "dangling.log")}, "symlink"},
		{nginxRef{refSocket, filepath.Join(l.sockets, "app.sock")}, "resolves to"},
		{nginxRef{refCertificate, filepath.Join(l.live, "loose.pem")}, "writable"},
		{nginxRef{refLog, filepath.Join(open, "access.log")}, "writable"},
		{nginxRef{refCertificate, filepath.Join(l.live, "absent.pem")}, "does not exist"},
		{nginxRef{refLog, filepath.Join(l.logs, "nodir", "access.log")}, "does not exist"},
	} {
		if _, err := resolveReferences(l.s, []nginxRef{c.ref}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s %s: %v (want %q)", c.ref.Kind, c.ref.Path, err, c.want)
		}
	}
	// A directory owned by an untrusted account is refused.
	mustWrite(t, filepath.Join(l.content, "ok", "index.html"), "x", 0o644)
	saved := referenceOwnerOK
	referenceOwnerOK = func(uint32) bool { return false }
	defer func() { referenceOwnerOK = saved }()
	if _, err := resolveReferences(l.s, []nginxRef{{refContent, filepath.Join(l.content, "ok")}}); err == nil || !strings.Contains(err.Error(), "owned by") {
		t.Fatalf("untrusted owner: %v", err)
	}
}

// The parser collects every file, directory and socket reference (in
// includes too) for resolution.
func TestNGINXConfigCollectsReferences(t *testing.T) {
	s := prodNGINXService()
	cfg, err := parseNGINXConfig(s, []byte(acceptedNGINX["TLS reverse proxy with upstream keepalive"]), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := map[nginxRef]bool{
		{refCertificate, "/etc/letsencrypt/live/example.com/fullchain.pem"}: true,
		{refCertificate, "/etc/letsencrypt/live/example.com/privkey.pem"}:   true,
		{refCertificate, "/lab/tls/chain.pem"}:                              true,
		{refCertificate, "/lab/htpasswd"}:                                   true,
		{refLog, "/var/log/nginx/access.log"}:                               true,
		{refLog, "/var/log/nginx/error.log"}:                                true,
		{refSocket, "/run/app/app.sock"}:                                    true,
	}
	got := map[nginxRef]bool{}
	for _, r := range cfg.refs {
		got[r] = true
	}
	for r := range want {
		if !got[r] {
			t.Errorf("missing reference %+v in %+v", r, cfg.refs)
		}
	}
}

// trusted_owners (U12) lets a socket or content directory be owned by an
// operator-named account (php-fpm's /run/php is owned by www-data); it
// never widens certificate or log directories, and writability is still
// refused.
func TestNGINXTrustedOwnersForSocketAndContentDirectories(t *testing.T) {
	l := newRefLab(t)
	mustWrite(t, filepath.Join(l.content, "site", "index.html"), "x", 0o644)
	mustWrite(t, filepath.Join(l.live, "cert.pem"), "cert", 0o644)
	saved := referenceOwnerOK
	referenceOwnerOK = func(uint32) bool { return false } // every directory is "someone else's"
	defer func() { referenceOwnerOK = saved }()
	content := nginxRef{refContent, filepath.Join(l.content, "site")}
	socket := nginxRef{refSocket, filepath.Join(l.sockets, "app.sock")}
	cert := nginxRef{refCertificate, filepath.Join(l.live, "cert.pem")}
	logRef := nginxRef{refLog, filepath.Join(l.logs, "access.log")}
	for _, r := range []nginxRef{content, socket, cert, logRef} {
		if _, err := resolveReferences(l.s, []nginxRef{r}); err == nil || !strings.Contains(err.Error(), "owned by") {
			t.Fatalf("%s without trusted_owners: %v", r.Kind, err)
		}
	}
	owners := [][]string{{strconv.Itoa(os.Geteuid())}}
	if u, err := user.Current(); err == nil && u.Uid == strconv.Itoa(os.Geteuid()) {
		if _, err := user.Lookup(u.Username); err == nil {
			owners = append(owners, []string{u.Username})
		}
	}
	for _, o := range owners {
		s := l.s
		s.TrustedOwners = o
		valid := testNGINXService()
		valid.TrustedOwners = o
		if err := valid.validate(); err != nil {
			t.Fatal(err)
		}
		if _, err := resolveReferences(s, []nginxRef{content, socket}); err != nil {
			t.Fatalf("trusted_owners %v: %v", o, err)
		}
		for _, r := range []nginxRef{cert, logRef} {
			if _, err := resolveReferences(s, []nginxRef{r}); err == nil || !strings.Contains(err.Error(), "owned by") {
				t.Fatalf("trusted_owners %v widened %s directories: %v", o, r.Kind, err)
			}
		}
	}
	s := l.s
	s.TrustedOwners = []string{strconv.Itoa(os.Geteuid())}
	open := filepath.Join(l.content, "open")
	if err := os.Mkdir(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveReferences(s, []nginxRef{{refContent, open}}); err == nil || !strings.Contains(err.Error(), "writable") {
		t.Fatalf("a world-writable trusted-owner directory: %v", err)
	}
	s.TrustedOwners = []string{"no-such-user-cvke"}
	if _, err := resolveReferences(s, []nginxRef{content}); err == nil || !strings.Contains(err.Error(), "trusted owner no-such-user-cvke") {
		t.Fatalf("unknown trusted owner: %v", err)
	}
	for _, bad := range [][]string{{"Bad Name"}, {"-1"}, {"www-data", "www-data"}, {""}, {"a", "b", "c", "d", "e", "f", "g", "h", "i"}} {
		valid := testNGINXService()
		valid.TrustedOwners = bad
		if err := valid.validate(); err == nil {
			t.Errorf("trusted_owners %q accepted", bad)
		}
	}
}
