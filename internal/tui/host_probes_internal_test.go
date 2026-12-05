// Tests that turning off host probes skips the LM Studio probe and the doctor's container TCP probe.

package tui

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/internal/connection"
	"github.com/glebenator/cvkeharness/internal/sandbox"
)

func acceptedWithin(t *testing.T, ln net.Listener, d time.Duration) int {
	t.Helper()
	n := 0
	for {
		if err := ln.(*net.TCPListener).SetDeadline(time.Now().Add(d)); err != nil {
			t.Fatal(err)
		}
		c, err := ln.Accept()
		if err != nil {
			return n
		}
		_ = c.Close()
		n++
	}
}

func drainPage(p *ConnectionPage, cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	msg := cmd()
	if batch, ok := msg.(tea.BatchMsg); ok {
		for _, sub := range batch {
			drainPage(p, sub)
		}
		return
	}
	if msg == nil {
		return
	}
	_, next := p.Update(msg)
	drainPage(p, next)
}

func TestNoHostProbesSkipsLMStudioProbe(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback listener: %v", err)
	}
	defer ln.Close()
	lm, _ := connection.ProviderByID("lmstudio")
	for _, off := range []bool{false, true} {
		dir := t.TempDir()
		th := NewTheme(true, nil)
		p := newConnectionPage(ConfigOptions{
			Theme:         th,
			ConfigDir:     filepath.Join(dir, "cfg"),
			HomeDir:       dir,
			NoHostProbes:  off,
			LookupEnv:     func(string) (string, bool) { return "", false },
			SandboxStatus: func() sandbox.Status { return sandbox.Status{} },
			Check: func(_ context.Context, prov connection.Provider, base, _ string) connection.CheckResult {
				if prov.ID == "lmstudio" && base == lm.DefaultBaseURL {
					if c, err := net.Dial("tcp", ln.Addr().String()); err == nil {
						_ = c.Close()
					}
				}
				return connection.CheckResult{State: connection.Unreachable}
			},
		}, th)
		p.Load()
		_, cmd := p.Update(connectionLoadedMsg{gen: p.loadGen, err: config.ErrNoConfig})
		drainPage(p, cmd)
		if p.mode != modeProviders {
			t.Fatalf("NoHostProbes=%v: mode = %v, want providers", off, p.mode)
		}
		if got := acceptedWithin(t, ln, 250*time.Millisecond); (got == 0) != off {
			t.Fatalf("NoHostProbes=%v: listener accepted %d connection(s)", off, got)
		}
		row := lineWith(ansi.Strip(p.View(100, 30)), "LM Studio")
		probed := strings.Contains(row, "Not reachable") || strings.Contains(row, "Running on port")
		if probed == off {
			t.Fatalf("NoHostProbes=%v: LM Studio row = %q", off, row)
		}
	}
}

func TestNoHostProbesSkipsDoctorContainerTCP(t *testing.T) {
	dir := t.TempDir()
	v := NewConfigView(ConfigOptions{ConfigDir: filepath.Join(dir, "cfg"), HomeDir: dir, NoHostProbes: true})
	msg, ok := v.RefreshCmd(false)().(configRefreshMsg)
	if !ok || len(msg.report.Checks) == 0 {
		t.Fatalf("doctor did not run: %+v", msg.report)
	}
	for _, c := range msg.report.Checks {
		if c.ID == "sandbox.container_tcp" {
			t.Fatalf("doctor probed container TCP ports with host probes off: %+v", c)
		}
	}
}
