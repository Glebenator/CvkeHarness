//go:build e2e && linux

package tools

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/securitypolicy"
)

// TestServiceManageSystemdE2E exercises service_manage against a real running
// systemd PID 1 instance using a throwaway unit. It is build-tagged with "e2e"
// and gated on CVKE_SYSTEMD_E2E=1 so it never touches a host's real services
// during ordinary test runs.
func TestServiceManageSystemdE2E(t *testing.T) {
	if os.Getenv("CVKE_SYSTEMD_E2E") != "1" {
		t.Skip("set CVKE_SYSTEMD_E2E=1 inside a systemd container to run")
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		t.Fatalf("systemd is unavailable: %v", err)
	}
	if pid1, err := os.ReadFile("/proc/1/comm"); err != nil || strings.TrimSpace(string(pid1)) != "systemd" {
		t.Fatalf("expected systemd as PID 1: %q, %v", pid1, err)
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatalf("systemd suite requires a disposable Docker container: %v", err)
	}

	const unit = "cvkeharness-e2e-dummy.service"
	unitPath := filepath.Join("/etc/systemd/system", unit)
	unitContent := `[Unit]
Description=CvkeHarness service_manage e2e throwaway unit

[Service]
Type=simple
ExecStart=/bin/sleep 300

[Install]
WantedBy=multi-user.target
`
	if err := os.WriteFile(unitPath, []byte(unitContent), 0o644); err != nil {
		t.Fatalf("write throwaway unit: %v", err)
	}
	t.Cleanup(func() {
		_ = exec.Command("systemctl", "stop", unit).Run()
		_ = exec.Command("systemctl", "disable", unit).Run()
		_ = os.Remove(unitPath)
		_ = exec.Command("systemctl", "daemon-reload").Run()
	})

	sel := securitypolicy.DefaultSelection()
	sel.Lists = map[string][]string{
		securitypolicy.ListServiceAllow: {"cvkeharness-e2e-*"},
	}
	pol, err := securitypolicy.Resolve(sel)
	if err != nil {
		t.Fatal(err)
	}
	tool, err := NewServiceManage(ServiceManageConfig{
		Policy:         pol,
		VerifyTimeout:  10 * time.Second,
		VerifyInterval: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// 1. daemon-reload so systemd sees the throwaway unit.
	res, err := tool.Run(ctx, json.RawMessage(`{"action":"daemon-reload"}`))
	if err != nil {
		t.Fatalf("daemon-reload: %v (out=%s)", err, res.Output)
	}

	// 2. start -> verified active (running).
	res, err = tool.Run(ctx, json.RawMessage(`{"action":"start","unit":"`+unit+`"}`))
	if err != nil || !strings.Contains(res.Output, "verified: active (running)") {
		t.Fatalf("start: err=%v out=%s", err, res.Output)
	}

	// 3. Review before restart shows live active state.
	card, err := tool.(Reviewer).Review(ctx, json.RawMessage(`{"action":"restart","unit":"`+unit+`"}`))
	if err != nil {
		t.Fatalf("Review(restart): %v", err)
	}
	if len(card.Changes) != 1 || !strings.Contains(card.Changes[0].Before, "active (running)") {
		t.Errorf("Review before state = %+v, want active (running)", card.Changes)
	}

	// 4. restart -> verified active (running).
	res, err = tool.Run(ctx, json.RawMessage(`{"action":"restart","unit":"`+unit+`"}`))
	if err != nil || !strings.Contains(res.Output, "verified: active (running)") {
		t.Fatalf("restart: err=%v out=%s", err, res.Output)
	}

	// 5. enable -> verified enabled.
	res, err = tool.Run(ctx, json.RawMessage(`{"action":"enable","unit":"`+unit+`"}`))
	if err != nil || !strings.Contains(res.Output, "enabled") {
		t.Fatalf("enable: err=%v out=%s", err, res.Output)
	}

	// 6. disable -> verified disabled.
	res, err = tool.Run(ctx, json.RawMessage(`{"action":"disable","unit":"`+unit+`"}`))
	if err != nil || !strings.Contains(res.Output, "disabled") {
		t.Fatalf("disable: err=%v out=%s", err, res.Output)
	}

	// 7. stop -> verified inactive (dead).
	res, err = tool.Run(ctx, json.RawMessage(`{"action":"stop","unit":"`+unit+`"}`))
	if err != nil || !strings.Contains(res.Output, "verified: inactive (dead)") {
		t.Fatalf("stop: err=%v out=%s", err, res.Output)
	}

	// 8. Failing unit -> Run returns error + failed state (and journal tail when journald is running).
	const failUnit = "cvkeharness-e2e-fail.service"
	failPath := filepath.Join("/etc/systemd/system", failUnit)
	failContent := `[Unit]
Description=CvkeHarness service_manage e2e failing unit

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'echo cvkeharness-e2e-boom; exit 1'
`
	if err := os.WriteFile(failPath, []byte(failContent), 0o644); err != nil {
		t.Fatalf("write failing unit: %v", err)
	}
	t.Cleanup(func() {
		_ = exec.Command("systemctl", "reset-failed", failUnit).Run()
		_ = os.Remove(failPath)
		_ = exec.Command("systemctl", "daemon-reload").Run()
	})
	if _, err := tool.Run(ctx, json.RawMessage(`{"action":"daemon-reload"}`)); err != nil {
		t.Fatalf("daemon-reload for failUnit: %v", err)
	}
	res, err = tool.Run(ctx, json.RawMessage(`{"action":"start","unit":"`+failUnit+`"}`))
	if err == nil {
		t.Fatalf("start on failing unit succeeded unexpectedly: out=%s", res.Output)
	}
	if !strings.Contains(res.Output, "FAILED") {
		t.Errorf("failing unit output missing FAILED header:\n%s", res.Output)
	}
}
