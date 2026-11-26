//go:build e2e && recoverydocker && !windows

package e2e_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/recovery"
	"gopkg.in/yaml.v3"
)

// These scenarios use the real Linux binary and actual NGINX master/workers.
// No mocked service process, host mounts, host networking or published ports.
func TestRecoveryDockerNGINX(t *testing.T) {
	const image = "nginx:stable-alpine@sha256:dc5069ad14f19660b141b21236140b91656bf89bbc3e2417c70ae650cd66104c"
	docker := func(args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		return exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	}
	must := func(args ...string) []byte {
		t.Helper()
		b, err := docker(args...)
		if err != nil {
			t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, b)
		}
		return b
	}
	if out, err := docker("image", "inspect", "--format", "{{.Id}}", image); err != nil {
		t.Fatalf("explicit NGINX lab requires preloaded official image %s (docker pull it first): %v\n%s", image, err, out)
	}
	binary := buildBinary(t, "linux", "recoveryfault")
	container := fmt.Sprintf("cvkeharness-nginx-%d", time.Now().UnixNano())
	must("create", "--name", container, "--label", "cvkeharness.test=recovery", "--network", "none", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--ulimit", "nofile=512:512", "--entrypoint", "sleep", image, "600")
	t.Cleanup(func() {
		if out, err := docker("rm", "-f", "-v", container); err != nil {
			t.Errorf("owned container cleanup: %v\n%s", err, out)
		}
	})
	must("cp", binary, container+":/cvkeharness")
	must("start", container)
	must("exec", container, "sh", "-c", "mkdir -p /lab /state /root/.cvkeharness; chmod 700 /state /root/.cvkeharness; head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \\n' > /etc/machine-id")
	copyText := func(path string, data []byte) {
		t.Helper()
		p := filepath.Join(t.TempDir(), "fixture")
		if err := os.WriteFile(p, data, 0644); err != nil {
			t.Fatal(err)
		}
		// docker cp preserves the host UID. Create the destination inside the
		// cap-dropped target so the fixture has the target executor's ownership.
		must("cp", p, container+":/fixture-input")
		must("exec", container, "cp", "/fixture-input", path+".fixture")
		must("exec", container, "mv", path+".fixture", path)
	}
	healthHash := sha256.Sum256([]byte("healthy"))
	svc := recovery.NGINXService{Name: "lab", Binary: "/usr/sbin/nginx", Prefix: "/lab", ConfigPath: "/lab/nginx.conf", PIDFile: "/lab/nginx.pid", HealthURL: "http://127.0.0.1:8080/health", HealthStatus: 200, HealthSHA256: hex.EncodeToString(healthHash[:]), TimeoutSeconds: 3, LogDirectories: []string{"/var/log/nginx"}}
	cfg := config.DefaultConfig()
	cfg.Recovery = &recovery.Config{Roots: []string{"/lab"}, Services: []recovery.NGINXService{svc}}
	configBytes, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	copyText("/root/.cvkeharness/config.yaml", configBytes)
	// v2 loads config.yaml only when it is owner-only (0600).
	must("exec", container, "chmod", "600", "/root/.cvkeharness/config.yaml")
	original := `user root;
worker_processes 1;
pid /lab/nginx.pid;
error_log stderr notice;
events { worker_connections 128; }
http {
 access_log off;
 default_type text/plain;
 client_body_temp_path /lab/client_body_temp_path;
 proxy_temp_path /lab/proxy_temp_path;
 fastcgi_temp_path /lab/fastcgi_temp_path;
 uwsgi_temp_path /lab/uwsgi_temp_path;
 scgi_temp_path /lab/scgi_temp_path;
 server { listen 127.0.0.1:8080;
  location = /health { add_header X-Cvke-Worker $pid always; return 200 "healthy"; }
  location / { return 200 "original"; }
 }
}`
	copyText(svc.ConfigPath, []byte(original))
	must("exec", container, svc.Binary, "-p", svc.Prefix, "-c", svc.ConfigPath)
	run := func(fault string, args ...string) (recovery.Operation, []byte, error) {
		a := []string{"exec"}
		if fault != "" {
			a = append(a, "-e", "CVKE_RECOVERY_FAULT="+fault)
		}
		a = append(a, container, "/cvkeharness", "recovery", "--state", "/state/state.db")
		out, err := docker(append(a, args...)...)
		var op recovery.Operation
		if err == nil {
			if decodeErr := json.Unmarshal(out, &op); decodeErr != nil {
				t.Fatalf("decode operation: %v\n%s", decodeErr, out)
			}
		}
		return op, out, err
	}
	prepare := func(candidate string) recovery.Operation {
		t.Helper()
		b, _ := json.Marshal(recovery.Request{Service: svc.Name, Changes: []recovery.Change{{Action: "replace", Path: svc.ConfigPath, Content: candidate}}})
		copyText("/request.json", b)
		op, out, err := run("", "prepare", "--request", "/request.json")
		if err != nil {
			t.Fatalf("prepare: %v\n%s", err, out)
		}
		return op
	}
	assertOriginal := func() {
		t.Helper()
		if got := must("exec", container, "cat", svc.ConfigPath); string(got) != original {
			t.Fatalf("original file not restored: %s", got)
		}
		if got := must("exec", container, "wget", "-qO-", "http://127.0.0.1:8080/"); string(got) != "original" {
			t.Fatalf("original worker response not restored: %q", got)
		}
	}
	// No staging file (.pending candidate or .validate copy) may outlive an
	// operation, whatever its outcome.
	assertNoStaging := func() {
		t.Helper()
		if got := must("exec", container, "find", "/lab", "-name", ".cvkeharness-*"); len(strings.TrimSpace(string(got))) != 0 {
			t.Fatalf("staging files left behind:\n%s", got)
		}
	}
	changed := strings.Replace(original, "original", "changed", 1)
	t.Run("fresh_descriptor_headroom_refusal", func(t *testing.T) {
		op := prepare(strings.Replace(changed, "worker_connections 128", "worker_connections 512", 1))
		if _, out, err := run("", "apply", op.ID, "--confirm", op.Digest); err == nil || !strings.Contains(string(out), "resource check refused") {
			t.Fatalf("descriptor bound not enforced: %v %s", err, out)
		}
		persisted, out, err := run("", "inspect", op.ID)
		if err != nil || persisted.Status != recovery.Ready {
			t.Fatalf("refusal changed status: %v %s", err, out)
		}
		found := false
		for _, check := range persisted.Checks {
			if check.Kind == "service_resources" {
				var evidence recovery.ServiceResourceEvidence
				if err = json.Unmarshal(check.Evidence, &evidence); err != nil {
					t.Fatal(err)
				}
				if evidence.MasterDescriptorLimit != 512 || evidence.Passed {
					t.Fatalf("wrong target measurement: %+v", evidence)
				}
				found = true
			}
		}
		if !found {
			t.Fatal("resource measurement missing")
		}
		assertOriginal()
	})
	t.Run("operator_connection_impact_refusal", func(t *testing.T) {
		request, _ := json.Marshal(recovery.Request{Service: svc.Name, Changes: []recovery.Change{{Action: "replace", Path: svc.ConfigPath, Content: strings.Replace(changed, "worker_connections 128", "worker_connections 8192", 1)}}})
		copyText("/request.json", request)
		if _, out, err := run("", "prepare", "--request", "/request.json"); err == nil || !strings.Contains(string(out), "impact limits") {
			t.Fatalf("operator impact bound not enforced: %v %s", err, out)
		}
		assertOriginal()
	})
	t.Run("crash_after_resource_measurement", func(t *testing.T) {
		op := prepare(changed)
		_, out, err := run("service_resources_checked", "apply", op.ID, "--confirm", op.Digest)
		assertRecoveryFaultExit(t, err, out)
		persisted, out, err := run("", "reconcile", op.ID)
		if err != nil || persisted.Status != recovery.Ready {
			t.Fatalf("read-only resource boundary mutated: %v %s", err, out)
		}
		assertOriginal()
	})
	t.Run("commit_then_offline_restore", func(t *testing.T) {
		op := prepare(changed)
		applied, out, err := run("", "apply", op.ID, "--confirm", op.Digest)
		if err != nil || applied.Status != recovery.Committed {
			t.Fatalf("apply: %v\n%s", err, out)
		}
		if got := must("exec", container, "wget", "-qO-", "http://127.0.0.1:8080/"); string(got) != "changed" {
			t.Fatalf("candidate was not served: %q", got)
		}
		// The saved adapter is sufficient even when the whole application
		// configuration (including all provider and service settings) is gone.
		must("exec", container, "mv", "/root/.cvkeharness/config.yaml", "/root/.cvkeharness/config.saved")
		restored, out, err := run("", "recover", op.ID, "--confirm", op.Digest)
		if err != nil || restored.Status != recovery.Recovered {
			t.Fatalf("recover: %v\n%s", err, out)
		}
		assertOriginal()
		must("exec", container, "mv", "/root/.cvkeharness/config.saved", "/root/.cvkeharness/config.yaml")
	})
	t.Run("unhealthy_candidate_restores_automatically", func(t *testing.T) {
		op := prepare(strings.Replace(changed, "healthy", "broken", 1))
		_, out, err := run("", "apply", op.ID, "--confirm", op.Digest)
		if err == nil {
			t.Fatalf("unhealthy change reported success: %s", out)
		}
		if !strings.Contains(string(out), "service health did not verify") {
			t.Fatalf("failure did not exercise health verification: %s", out)
		}
		persisted, out, err := run("", "inspect", op.ID)
		if err != nil || persisted.Status != recovery.Recovered {
			t.Fatalf("automatic recovery not recorded: %v\n%s", err, out)
		}
		assertOriginal()
	})
	for _, stage := range []string{"service_validating", "service_validated", "staged", "rechecked", "service_signaled", "service_healthy"} {
		t.Run("crash_"+stage, func(t *testing.T) {
			op := prepare(changed)
			_, out, err := run(stage, "apply", op.ID, "--confirm", op.Digest)
			assertRecoveryFaultExit(t, err, out)
			reconciled, out, err := run("", "reconcile", op.ID)
			if err != nil || reconciled.Status != recovery.Unknown {
				t.Fatalf("outcome was not unknown: %v\n%s", err, out)
			}
			assertNoStaging()
			restored, out, err := run("", "recover", op.ID, "--confirm", op.Digest)
			if err != nil || restored.Status != recovery.Recovered {
				t.Fatalf("offline recovery: %v\n%s", err, out)
			}
			assertOriginal()
		})
	}
	t.Run("concurrent_writer_blocks_restore_and_reload", func(t *testing.T) {
		op := prepare(changed)
		_, out, err := run("service_signaled", "apply", op.ID, "--confirm", op.Digest)
		assertRecoveryFaultExit(t, err, out)
		concurrent := strings.Replace(original, "original", "concurrent", 1)
		copyText(svc.ConfigPath, []byte(concurrent))
		if _, out, err := run("", "recover", op.ID, "--confirm", op.Digest); err == nil {
			t.Fatalf("overwrote conflicting writer: %s", out)
		}
		persisted, out, err := run("", "inspect", op.ID)
		if err != nil || persisted.Status != recovery.RecoveryFailed {
			t.Fatalf("missing failure evidence: %v\n%s", err, out)
		}
		if got := must("exec", container, "cat", svc.ConfigPath); string(got) != concurrent {
			t.Fatal("concurrent config changed")
		}
		// Explicit fixture/operator conflict resolution, then deterministic
		// recovery of the original operation. No automatic forced overwrite.
		copyText(svc.ConfigPath, []byte(changed))
		if _, out, err := run("", "recover", op.ID, "--confirm", op.Digest); err != nil {
			t.Fatalf("resolved conflict recovery: %v\n%s", err, out)
		}
		assertOriginal()
	})
	t.Run("production_reverse_proxy_reload_and_rollback", func(t *testing.T) {
		// A second, unmanaged NGINX is the application tier: two backends
		// that echo which one answered and the forwarded scheme.
		must("exec", container, "mkdir", "-p", "/backend", "/lab/tls", "/lab/snippets")
		copyText("/backend/nginx.conf", []byte(`user root;
pid /backend/nginx.pid;
error_log stderr notice;
events { worker_connections 64; }
http {
 access_log off;
 client_body_temp_path /backend/client_body; proxy_temp_path /backend/proxy; fastcgi_temp_path /backend/fastcgi; uwsgi_temp_path /backend/uwsgi; scgi_temp_path /backend/scgi;
 server { listen 127.0.0.1:9001; location / { return 200 "backend-a:$request_uri:$http_x_forwarded_proto"; } }
 server { listen 127.0.0.1:9002; location / { return 200 "backend-b:$request_uri:$http_x_forwarded_proto"; } }
}`))
		must("exec", container, svc.Binary, "-p", "/backend", "-c", "/backend/nginx.conf")
		t.Cleanup(func() { _, _ = docker("exec", container, "sh", "-c", "kill -QUIT $(cat /backend/nginx.pid)") })
		cert, key := selfSignedCertificate(t, "proxy.lab")
		copyText("/lab/tls/cert.pem", cert)
		copyText("/lab/tls/key.pem", key)
		must("exec", container, "chmod", "600", "/lab/tls/key.pem")
		must("exec", container, "cp", "/etc/nginx/mime.types", "/lab/mime.types")
		snippet := []byte("proxy_http_version 1.1;\nproxy_set_header Connection \"\";\nproxy_set_header Host $host;\nproxy_set_header X-Forwarded-Proto $scheme;\nproxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
		copyText("/lab/snippets/proxy-headers.conf", snippet)
		// Relative include and certificate paths resolve against /lab, so the
		// staged nginx -t must run beside the installed config to pass.
		const plainHealth = "listen 127.0.0.1:8080;"
		proxy := func(backend, healthListen, tlsExtra string) string {
			return `user root;
worker_processes 1;
pid /lab/nginx.pid;
error_log stderr notice;
events { worker_connections 128; }
http {
 include mime.types;
 default_type text/plain;
 log_format main '$remote_addr "$request" $status upstream=$upstream_addr';
 access_log /var/log/nginx/lab-proxy.log main;
 sendfile on; server_tokens off; keepalive_timeout 30;
 client_body_temp_path /lab/client_body_temp_path;
 proxy_temp_path /lab/proxy_temp_path;
 fastcgi_temp_path /lab/fastcgi_temp_path;
 uwsgi_temp_path /lab/uwsgi_temp_path;
 scgi_temp_path /lab/scgi_temp_path;
 upstream app { server 127.0.0.1:` + backend + ` max_fails=2 fail_timeout=5s; keepalive 8; }
 server { ` + healthListen + `
  location = /health { access_log off; add_header X-Cvke-Worker $pid always; return 200 "healthy"; }
  location / { return 200 "original"; }
 }
 server {
  listen 127.0.0.1:8081 default_server;
  server_name proxy.lab;
  location / { return 301 https://$host:8443$request_uri; }
 }
 server {
  listen 127.0.0.1:8443 ssl;
  http2 on;
  server_name proxy.lab *.proxy.lab;
  ssl_certificate tls/cert.pem;
  ssl_certificate_key tls/key.pem;` + tlsExtra + `
  ssl_protocols TLSv1.2 TLSv1.3;
  ssl_session_cache shared:SSL:1m;
  ssl_session_timeout 10m;
  add_header Strict-Transport-Security "max-age=31536000" always;
  location / {
   include snippets/proxy-headers.conf;
   proxy_pass http://app;
   proxy_read_timeout 10s;
  }
 }
}`
		}
		through := func() string {
			t.Helper()
			return string(must("exec", container, "curl", "-sS", "--max-time", "5", "-k", "--resolve", "proxy.lab:8443:127.0.0.1", "https://proxy.lab:8443/orders?id=7"))
		}
		apply := func(op recovery.Operation) (recovery.Operation, []byte, error) {
			return run("", "apply", op.ID, "--confirm", op.Digest)
		}
		proxyA, proxyB := proxy("9001", plainHealth, ""), proxy("9002", plainHealth, "")

		toA := prepare(proxyA)
		if n := len(toA.Plan.Service.Includes); n != 2 {
			t.Fatalf("include binding: %d %+v", n, toA.Plan.Service.Includes)
		}
		if applied, out, err := apply(toA); err != nil || applied.Status != recovery.Committed {
			t.Fatalf("apply reverse proxy: %v\n%s", err, out)
		}
		if got := through(); got != "backend-a:/orders?id=7:https" {
			t.Fatalf("TLS proxy through upstream: %q", got)
		}
		redirect := string(must("exec", container, "curl", "-sS", "--max-time", "5", "-o", "/dev/null", "-w", "%{http_code} %{redirect_url}", "-H", "Host: proxy.lab", "http://127.0.0.1:8081/cart"))
		if redirect != "301 https://proxy.lab:8443/cart" {
			t.Fatalf("HTTP to HTTPS redirect: %q", redirect)
		}
		if got := must("exec", container, "cat", "/var/log/nginx/lab-proxy.log"); !strings.Contains(string(got), `"GET /orders?id=7 HTTP/2.0" 200 upstream=127.0.0.1:9001` /* curl negotiates h2: http2 on took effect */) {
			t.Fatalf("access log in the allowed log directory: %s", got)
		}
		assertNoStaging()

		// A production change: point the upstream at the other backend.
		toB := prepare(proxyB)
		if applied, out, err := apply(toB); err != nil || applied.Status != recovery.Committed {
			t.Fatalf("apply upstream change: %v\n%s", err, out)
		}
		if got := through(); got != "backend-b:/orders?id=7:https" {
			t.Fatalf("reload did not take effect: %q", got)
		}

		// References resolve at prepare: a missing certificate is refused
		// before any plan exists.
		missing, _ := json.Marshal(recovery.Request{Service: svc.Name, Changes: []recovery.Change{{Action: "replace", Path: svc.ConfigPath, Content: proxy("9001", plainHealth, "\n  ssl_trusted_certificate tls/missing-chain.pem;")}}})
		copyText("/request.json", missing)
		if _, out, err := run("", "prepare", "--request", "/request.json"); err == nil || !strings.Contains(string(out), "does not exist") {
			t.Fatalf("missing certificate reference prepared: %v\n%s", err, out)
		}
		// A reviewed certificate swapped for a symlink out of the prefix
		// after prepare: the resolved reference no longer matches, so
		// neither nginx -t nor reload runs.
		swapped := prepare(proxyA)
		must("exec", container, "sh", "-c", "mv /lab/tls/cert.pem /lab/tls/cert.pem.saved && ln -s /etc/ssl/cert.pem /lab/tls/cert.pem")
		_, out, err := apply(swapped)
		must("exec", container, "sh", "-c", "rm /lab/tls/cert.pem && mv /lab/tls/cert.pem.saved /lab/tls/cert.pem")
		if err == nil || !strings.Contains(string(out), "changed since review") {
			t.Fatalf("swapped certificate reference applied: %v\n%s", err, out)
		}
		if got := must("exec", container, "cat", svc.ConfigPath); string(got) != proxyB {
			t.Fatal("config changed after a reference swap")
		}
		assertNoStaging()

		// Passes the grammar and reference checks, fails nginx -t: the
		// installed config is never touched and the service keeps serving.
		copyText("/lab/tls/garbage-chain.pem", []byte("not a certificate\n"))
		badCert := prepare(proxy("9001", plainHealth, "\n  ssl_trusted_certificate tls/garbage-chain.pem;"))
		_, out, err = apply(badCert)
		if err == nil || !strings.Contains(string(out), "NGINX syntax validation failed") {
			t.Fatalf("nginx -t failure not reported: %v\n%s", err, out)
		}
		if persisted, out, err := run("", "inspect", badCert.ID); err != nil || persisted.Status != recovery.ValidationFailed {
			t.Fatalf("validation failure not recorded: %v\n%s", err, out)
		}
		if got := must("exec", container, "cat", svc.ConfigPath); string(got) != proxyB {
			t.Fatal("config changed by a candidate that failed nginx -t")
		}
		if got := through(); got != "backend-b:/orders?id=7:https" {
			t.Fatalf("service disturbed by failed validation: %q", got)
		}
		assertNoStaging()

		// Passes nginx -t and reloads, then fails the worker health check
		// (TLS switched on for the health listener, so the plain-HTTP probe
		// gets 400): automatic rollback to the previous config.
		lockout := prepare(proxy("9001", "listen 127.0.0.1:8080 ssl;\n  ssl_certificate tls/cert.pem;\n  ssl_certificate_key tls/key.pem;", ""))
		_, out, err = apply(lockout)
		if err == nil || !strings.Contains(string(out), "service health did not verify") || !strings.Contains(string(out), "original configuration and worker health restored") {
			t.Fatalf("health failure did not roll back: %v\n%s", err, out)
		}
		if persisted, out, err := run("", "inspect", lockout.ID); err != nil || persisted.Status != recovery.Recovered {
			t.Fatalf("automatic rollback not recorded: %v\n%s", err, out)
		}
		if got := must("exec", container, "cat", svc.ConfigPath); string(got) != proxyB {
			t.Fatal("previous config not restored")
		}
		if got := through(); got != "backend-b:/orders?id=7:https" {
			t.Fatalf("service not healthy on the previous config: %q", got)
		}
		if got := must("exec", container, "wget", "-qO-", "http://127.0.0.1:8080/health"); string(got) != "healthy" {
			t.Fatalf("health after rollback: %q", got)
		}
		assertNoStaging()

		// Blocked directives never reach NGINX; the error names directive and line.
		for snippet, want := range map[string]string{
			"include /etc/nginx/nginx.conf;": `directive "include" include /etc/nginx/nginx.conf is outside the service prefix`,
			"lua_code_cache off;":            `directive "lua_code_cache" is blocked: executes embedded code`,
			"ssl_password_file /etc/shadow;": `directive "ssl_password_file" file /etc/shadow is outside the service prefix`,
		} {
			candidate := proxy("9001", plainHealth, "\n  "+snippet)
			want = fmt.Sprintf("/lab/nginx.conf:%d: %s", strings.Count(candidate[:strings.Index(candidate, snippet)], "\n")+1, want)
			request, _ := json.Marshal(recovery.Request{Service: svc.Name, Changes: []recovery.Change{{Action: "replace", Path: svc.ConfigPath, Content: candidate}}})
			copyText("/request.json", request)
			if _, out, err := run("", "prepare", "--request", "/request.json"); err == nil || !strings.Contains(string(out), want) {
				t.Fatalf("blocked candidate %q: %v\n%s", snippet, err, out)
			}
		}

		// Included files are bound by content: an edit after review refuses
		// execution until the reviewed bytes are back.
		backToA := prepare(proxyA)
		copyText("/lab/snippets/proxy-headers.conf", append(slices.Clone(snippet), []byte("proxy_set_header X-Injected 1;\n")...))
		if _, out, err := apply(backToA); err == nil || !strings.Contains(string(out), "changed since review") {
			t.Fatalf("changed include not refused: %v\n%s", err, out)
		}
		copyText("/lab/snippets/proxy-headers.conf", snippet)
		if applied, out, err := apply(backToA); err != nil || applied.Status != recovery.Committed {
			t.Fatalf("apply after include restored: %v\n%s", err, out)
		}
		if got := through(); got != "backend-a:/orders?id=7:https" {
			t.Fatalf("second reload: %q", got)
		}

		// Unwind in reverse order to the standalone baseline.
		for _, op := range []recovery.Operation{backToA, toB, toA} {
			if restored, out, err := run("", "recover", op.ID, "--confirm", op.Digest); err != nil || restored.Status != recovery.Recovered {
				t.Fatalf("recover %s: %v\n%s", op.ID, err, out)
			}
		}
		assertOriginal()
		assertNoStaging()
	})
	t.Run("dead_master_never_reports_service_recovered", func(t *testing.T) {
		op := prepare(changed)
		if _, out, err := run("", "apply", op.ID, "--confirm", op.Digest); err != nil {
			t.Fatalf("apply: %v\n%s", err, out)
		}
		must("exec", container, "kill", "-QUIT", strconv.Itoa(op.Plan.Service.Master.PID))
		_, out, err := run("", "recover", op.ID, "--confirm", op.Digest)
		if err == nil {
			t.Fatalf("dead master recovery reported success: %s", out)
		}
		persisted, out, err := run("", "inspect", op.ID)
		if err != nil || persisted.Status != recovery.RecoveryFailed {
			t.Fatalf("missing failed service recovery: %v\n%s", err, out)
		}
		if got := must("exec", container, "cat", svc.ConfigPath); string(got) != original {
			t.Fatal("file restoration did not complete")
		}
	})
}

// selfSignedCertificate returns a PEM certificate and EC key for name.
func selfSignedCertificate(t *testing.T, name string) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func assertRecoveryFaultExit(t *testing.T, err error, out []byte) {
	t.Helper()
	var exited *exec.ExitError
	if !errors.As(err, &exited) || exited.ExitCode() != 86 {
		t.Fatalf("expected instrumented process death (exit 86), got %v\n%s", err, out)
	}
}
