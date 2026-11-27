//go:build e2e

package tools

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/internal/proc"
)

// Two small public images pinned by digest (multi-arch index digests). The
// health check passes only on the 3.20 image, so an update to 3.22 fails
// its health check with no other change to the compose file, and a rollback
// to the journaled 3.20 digest is healthy again.
const (
	e2eGoodImage = "alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc" // 3.20
	e2eBadImage  = "alpine@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f" // 3.22
)

// TestComposeManageDockerE2E drives compose_manage against a real Docker
// engine in throwaway projects. It is build-tagged e2e and gated on
// CVKE_DOCKER_E2E=1; it removes every container, volume and network it
// creates.
func TestComposeManageDockerE2E(t *testing.T) {
	if os.Getenv("CVKE_DOCKER_E2E") != "1" {
		t.Skip("set CVKE_DOCKER_E2E=1 on a host with Docker and docker compose v2")
	}
	docker, err := proc.LookPath("docker")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(t.Context(), docker, "compose", "version").CombinedOutput(); err != nil {
		t.Fatalf("docker compose unavailable: %v\n%s", err, out)
	}
	for _, img := range []string{e2eGoodImage, e2eBadImage} {
		if out, err := exec.Command(docker, "pull", "-q", img).CombinedOutput(); err != nil {
			t.Fatalf("pull %s: %v\n%s", img, err, out)
		}
	}
	t.Run("stateless service is rolled back automatically", func(t *testing.T) {
		p := newE2EProject(t, docker, "")
		res := p.up(t, false)
		if !res.Failed || !strings.Contains(res.Output, "rolled back automatically to the journaled prior digest and verified healthy") {
			t.Fatalf("result = %+v", res)
		}
		if got := p.running(t); got != e2eGoodImage+" healthy" {
			t.Fatalf("after rollback the service runs %q", got)
		}
	})
	t.Run("failed first-time create is removed", func(t *testing.T) {
		p := newEmptyE2EProject(t, docker, "")
		p.write(t, e2eBadImage)
		raw := p.args("")
		card, err := p.tool.Review(context.Background(), raw)
		if err != nil || len(card.Changes) != 1 || card.Changes[0].Action != "create" {
			t.Fatalf("card = %+v, %v", card, err)
		}
		res, err := p.tool.Run(context.Background(), raw)
		if err != nil || !res.Failed || !strings.Contains(res.Output, "removed the containers this update created (volumes kept): app") {
			t.Fatalf("result = %+v, %v", res, err)
		}
		out, err := exec.Command(p.docker, "compose", "-p", p.name, "ps", "--all", "-q").Output()
		if err != nil || strings.TrimSpace(string(out)) != "" {
			t.Fatalf("a failed create left a container: %q, %v", out, err)
		}
	})
	t.Run("project .env and env_file reach the container, never the output", func(t *testing.T) {
		p := newEmptyE2EProject(t, docker, "")
		tag := make([]byte, 6)
		_, _ = rand.Read(tag)
		secret, fromFile := "e2e-s3cr3t-"+hex.EncodeToString(tag), "e2e-file-"+hex.EncodeToString(tag)
		files := map[string]string{
			".env":     "# interpolation\nAPP_IMAGE=" + e2eGoodImage + "\nAPP_SECRET=" + secret + "\n",
			".env.app": "FROM_FILE=" + fromFile + "\n",
			"compose.yaml": fmt.Sprintf("name: %s\nservices:\n  app:\n    image: ${APP_IMAGE}\n    command: [\"sleep\", \"3600\"]\n"+
				"    environment:\n      APP_SECRET: ${APP_SECRET}\n    env_file: .env.app\n"+
				"    healthcheck:\n      test: [\"CMD-SHELL\", \"grep -q '^3\\\\.20' /etc/alpine-release\"]\n"+
				"      interval: 1s\n      timeout: 2s\n      retries: 2\n      start_period: 1s\n", p.name),
		}
		for name, body := range files {
			if err := os.WriteFile(filepath.Join(p.dir, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		raw := p.args("")
		card, err := p.tool.Review(context.Background(), raw)
		if err != nil {
			t.Fatal(err)
		}
		text := approval.FormatCard(approval.Request{Card: card}, approval.FormatOptions{Width: 100})
		t.Logf("card:\n%s", text)
		if !strings.Contains(card.Summary, "Uses environment files .env (2 variables: APP_IMAGE, APP_SECRET), .env.app (1 variable: FROM_FILE)") ||
			len(card.Changes) != 1 || card.Changes[0].Action != "create" {
			t.Fatalf("card = %+v", card)
		}
		res, err := p.tool.Run(context.Background(), raw)
		if err != nil || res.Failed {
			t.Fatalf("up: %+v, %v", res, err)
		}
		for _, v := range []string{secret, fromFile} {
			if strings.Contains(text+res.Output+res.FailDetail, v) {
				t.Fatalf("value %s leaked:\n%s\n%s", v, text, res.Output)
			}
		}
		out, err := exec.Command(docker, "compose", "-p", p.name, "exec", "-T", "app", "sh", "-c", "echo \"$APP_SECRET $FROM_FILE\"").Output()
		if err != nil || strings.TrimSpace(string(out)) != secret+" "+fromFile {
			t.Fatalf("the container did not get the environment: %q, %v", out, err)
		}
		if got := p.running(t); !strings.HasSuffix(got, " healthy") {
			t.Fatalf("app runs %q", got)
		}
	})
	t.Run("stateful service halts and notifies", func(t *testing.T) {
		p := newE2EProject(t, docker, "    volumes:\n      - data:/data\nvolumes:\n  data: {}\n")
		res := p.up(t, true)
		if !res.Failed || !strings.Contains(res.Output, "HALTED, not rolled back") || !strings.Contains(res.FailDetail, "halted without rollback: app") {
			t.Fatalf("result = %+v", res)
		}
		if got := p.running(t); !strings.HasPrefix(got, e2eBadImage) {
			t.Fatalf("a halted stateful service was changed: it runs %q", got)
		}
		// The reported manual command restores the journaled digest.
		manual := regexp.MustCompile(`manual rollback: (.*)`).FindStringSubmatch(res.Output)
		if manual == nil {
			t.Fatalf("no manual rollback command in:\n%s", res.Output)
		}
		if out, err := exec.Command("/bin/sh", "-c", manual[1]).CombinedOutput(); err != nil {
			t.Fatalf("manual rollback %s: %v\n%s", manual[1], err, out)
		}
		if got := p.running(t); got != e2eGoodImage+" healthy" {
			t.Fatalf("after the manual rollback the service runs %q", got)
		}
	})
}

type e2eProject struct {
	docker, name, dir, extra string
	tool                     *composeManageTool
}

func newE2EProject(t *testing.T, docker, extra string) *e2eProject {
	t.Helper()
	p := newEmptyE2EProject(t, docker, extra)
	p.write(t, e2eGoodImage)
	raw := p.args("")
	if _, err := p.tool.Review(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	if res, err := p.tool.Run(context.Background(), raw); err != nil || res.Failed {
		t.Fatalf("initial up: %+v, %v", res, err)
	}
	return p
}

// newEmptyE2EProject is a project with no containers yet.
func newEmptyE2EProject(t *testing.T, docker, extra string) *e2eProject {
	t.Helper()
	suffix := make([]byte, 4)
	_, _ = rand.Read(suffix)
	p := &e2eProject{docker: docker, name: "cvke-e2e-" + hex.EncodeToString(suffix), extra: extra}
	// compose_manage names the project after its directory.
	p.dir = filepath.Join(t.TempDir(), p.name)
	if err := os.Mkdir(p.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		out, err := exec.Command(docker, "compose", "-p", p.name, "down", "-v", "--remove-orphans", "--timeout", "1").CombinedOutput()
		t.Logf("cleanup %s: %v %s", p.name, err, strings.TrimSpace(string(out)))
	})
	tl, err := NewComposeManage(ComposeManageConfig{Home: t.TempDir(), Host: "e2e", WaitTimeout: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	p.tool = tl.(*composeManageTool)
	return p
}

func (p *e2eProject) write(t *testing.T, image string) {
	t.Helper()
	spec := fmt.Sprintf("name: %s\nservices:\n  app:\n    image: %s\n    command: [\"sleep\", \"3600\"]\n"+
		"    healthcheck:\n      test: [\"CMD-SHELL\", \"grep -q '^3\\\\.20' /etc/alpine-release\"]\n"+
		"      interval: 1s\n      timeout: 2s\n      retries: 2\n      start_period: 1s\n%s", p.name, image, p.extra)
	if err := os.WriteFile(filepath.Join(p.dir, "compose.yaml"), []byte(spec), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (p *e2eProject) args(extra string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"action":"up","project_dir":%q%s}`, p.dir, extra))
}

// up updates app to the failing image through Review and Run and returns
// the result; stateful says whether the card must be a stateful Tier 2 one.
func (p *e2eProject) up(t *testing.T, stateful bool) Result {
	t.Helper()
	p.write(t, e2eBadImage)
	raw := p.args("")
	card, err := p.tool.Review(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("card:\n%s", approval.FormatCard(approval.Request{Card: card}, approval.FormatOptions{Width: 100}))
	if len(card.Changes) != 1 || card.Changes[0].Action != "update" || card.Changes[0].Stateful != stateful {
		t.Fatalf("card changes = %+v", card.Changes)
	}
	res, err := p.tool.Run(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("result (failed=%v, %s):\n%s", res.Failed, res.FailDetail, res.Output)
	return res
}

// running returns "<image as configured> <health>" of the app container.
func (p *e2eProject) running(t *testing.T) string {
	t.Helper()
	out, err := exec.Command(p.docker, "compose", "-p", p.name, "ps", "--format", "{{.Image}} {{.Health}}", "app").Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(out))
}
