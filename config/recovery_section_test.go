package config

import (
	"strings"
	"testing"
)

func TestRecoverySectionDecodesStrictlyAndClonesDeeply(t *testing.T) {
	data := []byte(`version: 2
recovery:
  roots: [/srv/app]
  max_files: 10
  services:
    - name: web
      binary: /usr/sbin/nginx
      config_path: /srv/nginx/nginx.conf
      prefix: /srv/nginx
      pid_file: /srv/nginx/nginx.pid
      health_url: http://127.0.0.1:8080/health
      health_status: 200
      health_sha256: 0000000000000000000000000000000000000000000000000000000000000000
      timeout_seconds: 5
  fleet:
    limits: {max_hosts: 2, max_files: 10, max_bytes: 1024, max_services: 1, max_repair_attempts: 1, max_age_seconds: 60}
`)
	cfg, err := DecodeStrict(data, "config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Recovery == nil || len(cfg.Recovery.Roots) != 1 || cfg.Recovery.MaxFiles != 10 || len(cfg.Recovery.Services) != 1 || cfg.Recovery.Fleet.Limits.MaxHosts != 2 {
		t.Fatalf("recovery section: %+v", cfg.Recovery)
	}
	clone := cfg.Clone()
	clone.Recovery.Roots[0] = "/elsewhere"
	clone.Recovery.Services[0].Name = "other"
	if cfg.Recovery.Roots[0] != "/srv/app" || cfg.Recovery.Services[0].Name != "web" {
		t.Fatal("Clone shares recovery slices")
	}
	opts := cfg.Recovery.Options("policy-hash")
	if opts.Policy != "policy-hash" || opts.Limits.MaxFiles != 10 || opts.Limits.MaxBytes == 0 || len(opts.Services) != 1 {
		t.Fatalf("engine options: %+v", opts)
	}
	if _, err := DecodeStrict([]byte("version: 2\nrecovery:\n  roots: [/srv]\n  unknown_budget: 1\n"), "config.yaml"); err == nil || !strings.Contains(err.Error(), "unknown_budget") {
		t.Fatalf("unknown recovery key accepted: %v", err)
	}
}
