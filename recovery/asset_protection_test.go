package recovery

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecoveryExecutableCannotBeReplacedByTypedFileOrSnapshot(t *testing.T) {
	e, root := fixture(t)
	path := filepath.Join(root, "cvkeharness")
	put(t, path, "fixture executable")
	e.executable = path
	if _, err := e.Prepare(context.Background(), Request{Changes: []Change{{Action: "delete", Path: path}}}); err == nil || !strings.Contains(err.Error(), "executable is protected") {
		t.Fatalf("file protection: %v", err)
	}
	target := SnapshotTarget{Name: "work", Path: root, Store: filepath.Join(filepath.Dir(root), ".cvkeharness-snapshots"), MaxEntries: 100, MaxLogicalBytes: 1024}
	if _, err := e.snapshotHandles(target); err == nil || !strings.Contains(err.Error(), "running recovery executable") {
		t.Fatalf("snapshot protection: %v", err)
	}
	content(t, path, "fixture executable")
}

func TestSnapshotCannotReplaceConfiguredServiceExecutable(t *testing.T) {
	e, root := fixture(t)
	s := testNGINXService()
	s.Binary = filepath.Join(root, "nginx")
	e.services[s.Name] = s
	target := SnapshotTarget{Name: "work", Path: root, Store: filepath.Join(filepath.Dir(root), ".cvkeharness-snapshots"), MaxEntries: 100, MaxLogicalBytes: 1024}
	if _, err := e.snapshotHandles(target); err == nil || !strings.Contains(err.Error(), "service transaction") {
		t.Fatalf("snapshot service executable protection: %v", err)
	}
}

func TestProtectedTargetsRefusedInEverySpelling(t *testing.T) {
	e, root := fixture(t)
	for _, path := range []string{
		"/etc/sudoers.d", "/etc/sudoers.d/90-cvke", "/etc/sudoers", "/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow", "/etc/master.passwd",
		"/private/etc/sudoers.d/90-cvke", "/ETC/Sudoers.D/90-cvke", "/System/Volumes/Data/private/etc/sudoers.d/x",
		"/etc/ssh/ssh_host_ed25519_key", "/etc/letsencrypt/live/example.com/privkey.pem", "/etc/wireguard/wg0.conf",
		"/var/run/docker.sock", "/run/podman/podman.sock", "/run/user/1000/docker.sock",
		filepath.Join(root, ".ssh", "authorized_keys"), filepath.Join(root, ".SSH", "config"), filepath.Join(root, ".colima", "default", "docker.sock"),
		filepath.Join(root, ".orbstack", "run", "docker.sock"), filepath.Join(root, ".lima", "vm", "ssh.sock"), filepath.Join(root, "Library", "Keychains", "login.keychain-db"),
		filepath.Join(root, ".config", "gcloud", "credentials.db"), filepath.Join(root, ".local", "share", "containers", "podman", "machine", "key"),
		filepath.Join(root, "tls", "server.key"), filepath.Join(root, "tls", "chain.pem"), filepath.Join(root, "app", ".env"), filepath.Join(root, ".netrc"), filepath.Join(root, "id_ed25519"),
		filepath.Join(root, ".cvkeharness-0123-0000.pending"),
	} {
		if _, err := e.checkPath(path); err == nil || !strings.Contains(err.Error(), "protected") {
			t.Errorf("%s: %v", path, err)
		}
	}
	for _, path := range []string{"/etc/sudoers.d/", "/etc/./sudoers.d/x", "/etc/sudoers.d/../sudoers", "//etc/sudoers.d/x", "etc/sudoers.d/x"} {
		if _, err := e.checkPath(path); err == nil || !strings.Contains(err.Error(), "clean") {
			t.Errorf("unclean %s: %v", path, err)
		}
	}
	for _, path := range []string{filepath.Join(root, "nginx.conf"), filepath.Join(root, "etc", "ssh", "sshd_config"), filepath.Join(root, "sudoers.d.txt"), filepath.Join(root, "keys", "README")} {
		if _, err := e.checkPath(path); err != nil {
			t.Errorf("ordinary target %s refused: %v", path, err)
		}
	}
	// Prepare refuses before reading: no plan is journaled for a protected path.
	put(t, filepath.Join(root, "server.key"), "key")
	if _, err := e.Prepare(context.Background(), Request{Changes: []Change{{Action: "replace", Path: filepath.Join(root, "server.key"), Content: "x"}}}); err == nil || !strings.Contains(err.Error(), "protected") {
		t.Fatalf("prepare of private key: %v", err)
	}
	content(t, filepath.Join(root, "server.key"), "key")
}
