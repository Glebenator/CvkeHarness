// Tests strict YAML decoding, validation, and deep cloning of recovery configuration.

package recovery

import (
	"bytes"
	"errors"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type document struct {
	Recovery *Config `yaml:"recovery"`
}

func decodeDocument(t *testing.T, text string) (*Config, error) {
	t.Helper()
	var doc document
	dec := yaml.NewDecoder(bytes.NewReader([]byte(text)))
	dec.KnownFields(true)
	err := dec.Decode(&doc)
	return doc.Recovery, err
}

const validSection = `recovery:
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
      content_directories: [/srv/www]
  fleet:
    limits: {max_hosts: 2, max_files: 10, max_bytes: 1024, max_services: 1, max_repair_attempts: 1, max_age_seconds: 60}
`

func TestConfigValidatedWhenDecoded(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("recovery is unsupported on Windows")
	}
	cfg, err := decodeDocument(t, validSection)
	if err != nil || cfg == nil || len(cfg.Services) != 1 || cfg.Services[0].ContentDirectories[0] != "/srv/www" {
		t.Fatalf("valid section: %+v %v", cfg, err)
	}
	for name, edit := range map[string][2]string{
		"relative root":         {"roots: [/srv/app]", "roots: [srv/app]"},
		"whole filesystem root": {"roots: [/srv/app]", "roots: [/]"},
		"duplicate root":        {"roots: [/srv/app]", "roots: [/srv/app, /srv/app]"},
		"file budget":           {"max_files: 10", "max_files: 100000"},
		"health address":        {"http://127.0.0.1:8080/health", "http://10.0.0.1:8080/health"},
		"content overlap":       {"content_directories: [/srv/www]", "content_directories: [/srv/nginx]"},
		"fleet limits":          {"max_hosts: 2", "max_hosts: 99"},
		"trusted owner":         {"content_directories: [/srv/www]", "content_directories: [/srv/www]\n      trusted_owners: [\"www data\"]"},
	} {
		_, err := decodeDocument(t, strings.Replace(validSection, edit[0], edit[1], 1))
		var ce *ConfigError
		if !errors.As(err, &ce) || ce.Line != 2 {
			t.Errorf("%s: %v", name, err)
		}
	}
	if cfg, err := decodeDocument(t, strings.Replace(validSection, "content_directories: [/srv/www]", "content_directories: [/srv/www]\n      trusted_owners: [www-data, \"33\"]", 1)); err != nil ||
		strings.Join(cfg.Services[0].TrustedOwners, ",") != "www-data,33" {
		t.Fatalf("trusted_owners: %+v %v", cfg, err)
	}
	_, err = decodeDocument(t, strings.Replace(validSection, "max_files: 10", "max_files: 10\n  unknown_budget: 1", 1))
	var typeErr *yaml.TypeError
	if !errors.As(err, &typeErr) || !strings.Contains(err.Error(), "line 4: field unknown_budget not found") {
		t.Fatalf("unknown field: %v", err)
	}
	_, err = decodeDocument(t, strings.Replace(validSection, "      timeout_seconds: 5", "      timeout_seconds: 5\n      reload_command: /bin/sh", 1))
	if !errors.As(err, &typeErr) || !strings.Contains(err.Error(), "field reload_command not found") {
		t.Fatalf("nested unknown field: %v", err)
	}
}

func TestConfigCloneIsDeep(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("recovery is unsupported on Windows")
	}
	cfg, err := decodeDocument(t, validSection)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Services[0].CertificateDirectories = []string{"/etc/letsencrypt/live"}
	cfg.Services[0].LogDirectories = []string{"/var/log/nginx"}
	cfg.Services[0].UpstreamSockets = []string{"/run/app.sock"}
	clone := cfg.Clone()
	clone.Services[0].ContentDirectories[0] = "/elsewhere"
	clone.Services[0].CertificateDirectories[0] = "/elsewhere"
	clone.Services[0].LogDirectories[0] = "/elsewhere"
	clone.Services[0].UpstreamSockets[0] = "/elsewhere"
	s := cfg.Services[0]
	if s.ContentDirectories[0] != "/srv/www" || s.CertificateDirectories[0] != "/etc/letsencrypt/live" || s.LogDirectories[0] != "/var/log/nginx" || s.UpstreamSockets[0] != "/run/app.sock" {
		t.Fatalf("Clone shares NGINX reference lists: %+v", s)
	}
	opts := cfg.Options("policy")
	opts.Services[0].ContentDirectories[0] = "/elsewhere"
	if cfg.Services[0].ContentDirectories[0] != "/srv/www" {
		t.Fatal("Options shares NGINX reference lists")
	}
}
