//go:build e2e && recoverydocker && !windows

package e2e_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/glebenator/cvkeharness/config"
	"github.com/glebenator/cvkeharness/recovery"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
	"gopkg.in/yaml.v3"
)

// Three disposable containers share an owned internal Docker network. They
// expose no ports, mounts, host credentials or Docker socket. Targets receive
// only OpenSSH's required setuid/setgid/chroot capabilities, not host privileges.
// Each target is enrolled with the authorized_keys line "recovery fleet
// enroll-snippet" generates, so every session is forced into fleet-dispatch;
// no shell or wrapper runs on a target. This is container evidence for
// pinned SSH dispatch; reboot remains VM-tested.
func TestRecoveryDockerFleet(t *testing.T) {
	const image = "cvkeharness-recovery-vm:alpine323"
	docker := func(input []byte, args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		c := exec.CommandContext(ctx, "docker", args...)
		c.Stdin = bytes.NewReader(input)
		return c.CombinedOutput()
	}
	must := func(args ...string) []byte {
		t.Helper()
		b, err := docker(nil, args...)
		if err != nil {
			t.Fatalf("docker %v: %v\n%s", args, err, b)
		}
		return b
	}
	must("image", "inspect", image, "--format", "{{.Id}}")
	binary := buildBinary(t, "linux", "recoveryfault")
	name := fmt.Sprintf("cvkeharness-fleet-%d", time.Now().UnixNano())
	network := name + "-network"
	must("network", "create", "--internal", "--label", "cvkeharness.test=recovery", network)
	t.Cleanup(func() {
		if b, err := docker(nil, "network", "rm", network); err != nil {
			t.Errorf("owned network cleanup %v\n%s", err, b)
		}
	})
	containers := []string{name + "-controller", name + "-one", name + "-two"}
	controller := containers[0]
	for i, c := range containers {
		a := []string{"create", "--name", c, "--label", "cvkeharness.test=recovery", "--network", network, "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "96", "--memory", "256m", "--cpus", "1", "--entrypoint", "/bin/sh"}
		if i > 0 {
			a = append(a, "--cap-add", "SETUID", "--cap-add", "SETGID", "--cap-add", "SYS_CHROOT")
		}
		must(append(a, image, "-c", "sleep 1200")...)
		t.Cleanup(func() {
			if b, err := docker(nil, "rm", "-f", "-v", c); err != nil {
				t.Errorf("owned container cleanup %v\n%s", err, b)
			}
		})
		if i == 0 {
			must("cp", binary, c+":/cvkeharness")
		} else {
			must("cp", binary, c+":/usr/local/bin/cvkeharness")
		}
		must("start", c)
		must("exec", c, "sh", "-c", "mkdir -p /lab /state /root/.cvkeharness /run/sshd; chmod 700 /state /root/.cvkeharness; head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \\n' > /etc/machine-id")
	}
	write := func(container, path string, b []byte) {
		t.Helper()
		cmd := exec.Command("docker", "exec", "-i", container, "sh", "-c", "cat > '"+path+"' && chmod 600 '"+path+"'")
		cmd.Stdin = bytes.NewReader(b)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("write fixture %v %s", err, out)
		}
	}
	must("exec", controller, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "/state/client-key")
	controllerIP := strings.TrimSpace(string(must("inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", controller)))
	// The supported enrolment path: the controller prints the exact line.
	snippet, err := exec.Command("docker", "exec", controller, "/cvkeharness", "recovery", "fleet", "enroll-snippet", "--from", controllerIP, "--key", "/state/client-key.pub").Output()
	if err != nil {
		t.Fatalf("enroll-snippet: %v", err)
	}
	enrolled := strings.TrimSpace(string(snippet))
	if want := `restrict,command="/usr/local/bin/cvkeharness recovery fleet-dispatch",from="` + controllerIP + `" ssh-ed25519 `; !strings.HasPrefix(enrolled, want) || strings.Count(enrolled, "\n") != 0 {
		t.Fatalf("enroll snippet %q", snippet)
	}
	// A target applies its own policy to controller requests and delegates
	// them only with remote.mutations: allow (see README "What enrolling a
	// controller delegates"); targetYAMLWith builds the variants.
	targetYAMLWith := func(remoteMutations string) []byte {
		c := config.DefaultConfig()
		c.Recovery = &recovery.Config{Roots: []string{"/lab"}}
		if remoteMutations != "" {
			if err := c.Security.SetOverride(sp.SettingRemoteMutation, remoteMutations); err != nil {
				t.Fatal(err)
			}
		}
		b, _ := yaml.Marshal(c)
		return b
	}
	targetYAML := targetYAMLWith("allow")
	// The default (reasonable) policy, unchanged: fleet needs no credential
	// access override.
	cfg := config.DefaultConfig()
	cfg.Recovery = &recovery.Config{}
	cfg.Recovery.Fleet.Limits = recovery.DefaultFleetLimits()
	for i, c := range containers[1:] {
		// Reuse only the pinned guest's installed OpenSSH payload in the owned
		// container; no package downloads or image/host changes are needed.
		must("exec", c, "sh", "-c", "cp /guest/usr/sbin/sshd /usr/sbin/sshd; cp -a /guest/usr/lib/ssh /usr/lib/; cp /guest/etc/passwd /etc/passwd; cp /guest/etc/group /etc/group; cp /guest/etc/shadow /etc/shadow")
		write(c, "/state/authorized_keys", []byte(enrolled+"\n"))
		write(c, "/root/.cvkeharness/config.yaml", targetYAML)
		must("exec", c, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "/state/host-key")
		// PermitUserEnvironment admits only the lab binary's fault switch, so
		// a test can make the real dispatcher die after its engine commits
		// (an actual lost acknowledgement) by adding environment= to the
		// enrolled line.
		write(c, "/state/sshd_config", []byte("Port 2222\nListenAddress 0.0.0.0\nHostKey /state/host-key\nPidFile /state/sshd.pid\nAuthorizedKeysFile /state/authorized_keys\nPermitRootLogin prohibit-password\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nAllowUsers root\nAllowTcpForwarding no\nX11Forwarding no\nUseDNS no\nPermitUserEnvironment CVKE_RECOVERY_FAULT\n"))
		must("exec", c, "/usr/sbin/sshd", "-t", "-f", "/state/sshd_config")
		must("exec", "-d", c, "/usr/sbin/sshd", "-D", "-e", "-f", "/state/sshd_config")
		identity := must("exec", "-e", "SSH_ORIGINAL_COMMAND=cvke-fleet/1 identity", c, "/usr/local/bin/cvkeharness", "recovery", "fleet-dispatch")
		var id recovery.FleetResponse
		if err := json.Unmarshal(identity, &id); err != nil || id.Status != recovery.FleetOK || len(id.Target) != 64 {
			t.Fatalf("identity %v %s", err, identity)
		}
		ip := strings.TrimSpace(string(must("inspect", "--format", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", c)))
		pub := strings.Fields(string(must("exec", c, "cat", "/state/host-key.pub")))
		if len(pub) < 2 {
			t.Fatal("missing host public key")
		}
		known := fmt.Sprintf("/state/known-%d", i)
		write(controller, known, []byte(id.Target+" "+pub[0]+" "+pub[1]+"\n"))
		cfg.Recovery.Fleet.Hosts = append(cfg.Recovery.Fleet.Hosts, recovery.FleetHost{Name: fmt.Sprintf("host%d", i), Address: ip, Port: 2222, User: "root", ExpectedTarget: id.Target, SSHBinary: "/usr/bin/ssh", IdentityFile: "/state/client-key", KnownHostsFile: known, TimeoutSeconds: 10})
	}
	saveConfig := func() { b, _ := yaml.Marshal(cfg); write(controller, "/root/.cvkeharness/config.yaml", b) }
	saveConfig()
	// The controller keeps its state in /state (its fleet key and
	// known-hosts must live in the protected state directory); targets use
	// the default ~/.cvkeharness/state.db, which is what fleet-dispatch opens.
	cli := func(container, fault string, args ...string) ([]byte, error) {
		a := []string{"exec"}
		if fault != "" {
			a = append(a, "-e", "CVKE_RECOVERY_FAULT="+fault)
		}
		if container == controller {
			a = append(a, container, "/cvkeharness", "recovery", "--state", "/state/state.db")
		} else {
			a = append(a, container, "/usr/local/bin/cvkeharness", "recovery")
		}
		return docker(nil, append(a, args...)...)
	}
	// sshTarget opens one session to target i with the pinned controller
	// key and host key, requesting remote (which the enrolled line forces
	// into fleet-dispatch whatever it is).
	sshTarget := func(from string, i int, remote string) ([]byte, error) {
		h := cfg.Recovery.Fleet.Hosts[i]
		// stdout only: the dispatcher's refusal also writes a line to stderr.
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return exec.CommandContext(ctx, "docker", "exec", from, "/usr/bin/ssh", "-F", "none", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+h.KnownHostsFile, "-o", "HostKeyAlias="+h.ExpectedTarget, "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=5", "-i", "/state/client-key", "-p", "2222", "-l", "root", "--", h.Address, remote).Output()
	}
	batchCLI := func(fault string, args ...string) (recovery.FleetBatch, []byte, error) {
		out, err := cli(controller, fault, append([]string{"fleet"}, args...)...)
		var b recovery.FleetBatch
		if err == nil {
			if dErr := json.Unmarshal(out, &b); dErr != nil {
				t.Fatalf("batch decode %v %s", dErr, out)
			}
		}
		return b, out, err
	}
	// writePlans seeds /lab/<name> on every target (lab setup, not a
	// recovery step) and writes the controller's reviewed host plans. No
	// target is prepared out of band: each target's own executor prepares
	// its plan when the controller sends it over the pinned transport.
	writePlans := func(testName string, rollout ...recovery.FleetRollout) {
		var plans []recovery.FleetPrepareRequest
		for i, c := range containers[1:] {
			path := "/lab/" + testName
			write(c, path, []byte("original"))
			plans = append(plans, recovery.FleetPrepareRequest{Host: fmt.Sprintf("host%d", i), Changes: []recovery.Change{{Action: "replace", Path: path, Content: "changed"}}})
		}
		request := map[string]any{"requests": plans}
		if len(rollout) > 0 {
			request["rollout"] = rollout[0]
		}
		b, _ := json.Marshal(request)
		write(controller, "/state/batch.json", b)
	}
	prepareBatch := func(testName string, rollout ...recovery.FleetRollout) recovery.FleetBatch {
		writePlans(testName, rollout...)
		b, out, err := batchCLI("", "prepare", "--request", "/state/batch.json")
		if err != nil || b.Status != recovery.Ready || len(b.Plan.Entries) != 2 {
			t.Fatalf("remote batch prepare %v %s", err, out)
		}
		for i, en := range b.Plan.Entries {
			if en.Operation.Target != cfg.Recovery.Fleet.Hosts[i].ExpectedTarget || en.Operation.Plan.Entries[0].Path != "/lab/"+testName {
				t.Fatalf("entry %d is not the reviewed plan for its host", i)
			}
		}
		return b
	}
	// diag runs a typed diagnostic through the controller CLI.
	diag := func(args ...string) (recovery.FleetDiagnostic, []byte, error) {
		out, err := exec.Command("docker", append([]string{"exec", controller, "/cvkeharness", "recovery", "--state", "/state/state.db", "fleet"}, args...)...).Output()
		var d recovery.FleetDiagnostic
		if dErr := json.Unmarshal(out, &d); dErr != nil {
			t.Fatalf("diagnostic decode %v %s", dErr, out)
		}
		return d, out, err
	}
	assertFile := func(i int, path, want string) {
		t.Helper()
		got := string(must("exec", containers[i+1], "cat", "/lab/"+path))
		if got != want {
			t.Fatalf("target %d: %q want %q", i, got, want)
		}
	}
	t.Run("serial_commit_and_offline_restore", func(t *testing.T) {
		b := prepareBatch("serial")
		b, out, err := batchCLI("", "apply", b.ID, "--confirm", b.Digest)
		if err != nil || b.Status != recovery.Committed {
			t.Fatalf("%v %s", err, out)
		}
		assertFile(0, "serial", "changed")
		assertFile(1, "serial", "changed")
		must("exec", controller, "rm", "/root/.cvkeharness/config.yaml")
		b, out, err = batchCLI("", "recover", b.ID, "--confirm", b.Digest)
		if err != nil || b.Status != recovery.Recovered {
			t.Fatalf("offline recovery %v %s", err, out)
		}
		assertFile(0, "serial", "original")
		assertFile(1, "serial", "original")
		saveConfig()
	})
	t.Run("enrolled_key_only_reaches_fleet_dispatch", func(t *testing.T) {
		out, err := sshTarget(controller, 0, "cvke-fleet/1 identity")
		var r recovery.FleetResponse
		if err != nil || json.Unmarshal(out, &r) != nil || r.Target != cfg.Recovery.Fleet.Hosts[0].ExpectedTarget {
			t.Fatalf("protocol identity over SSH %v %s", err, out)
		}
		for _, remote := range []string{"id", "sh -c 'touch /lab/owned'", "cvke-fleet/1 identity; touch /lab/owned", "/usr/local/bin/cvkeharness recovery list", "cvke-fleet/1 identity $(touch /lab/owned)"} {
			out, err = sshTarget(controller, 0, remote)
			if err == nil || json.Unmarshal(out, &r) != nil || r.Status != recovery.FleetRefused || r.Code != recovery.CodeBadCommand {
				t.Fatalf("%q was not refused by fleet-dispatch: %v %s", remote, err, out)
			}
		}
		if _, err = docker(nil, "exec", containers[1], "test", "-e", "/lab/owned"); err == nil {
			t.Fatal("an injected command ran on the target")
		}
		// from= binds the key to the controller's address.
		key := must("exec", controller, "cat", "/state/client-key")
		write(containers[2], "/state/client-key", key)
		write(containers[2], cfg.Recovery.Fleet.Hosts[0].KnownHostsFile, must("exec", controller, "cat", cfg.Recovery.Fleet.Hosts[0].KnownHostsFile))
		if out, err = sshTarget(containers[2], 0, "cvke-fleet/1 identity"); err == nil {
			t.Fatalf("key accepted from a non-controller address: %s", out)
		}
		must("exec", containers[2], "rm", "-f", "/state/client-key")
	})
	t.Run("disconnect_after_apply_stops_second_target", func(t *testing.T) {
		b := prepareBatch("disconnect")
		// The lab binary's dispatcher exits right after its engine commits,
		// before answering: the controller never sees the acknowledgement.
		write(containers[1], "/state/authorized_keys", []byte(`environment="CVKE_RECOVERY_FAULT=committed",`+enrolled+"\n"))
		_, out, err := batchCLI("", "apply", b.ID, "--confirm", b.Digest)
		if err == nil {
			t.Fatal("dropped connection was reported committed")
		}
		t.Logf("lost acknowledgement stopped controller: %v", err)
		b, out, err = batchCLI("", "inspect", b.ID)
		if err != nil || b.Status != recovery.Unknown || b.Outcomes[1].Dispatched {
			t.Fatalf("%v %s", err, out)
		}
		assertFile(0, "disconnect", "changed")
		assertFile(1, "disconnect", "original")
		write(containers[1], "/state/authorized_keys", []byte(enrolled+"\n"))
		if _, _, err = batchCLI("", "apply", b.ID, "--confirm", b.Digest); err == nil {
			t.Fatal("uncertain apply replayed")
		}
		b, out, err = batchCLI("", "reconcile", b.ID)
		if err != nil || b.Outcomes[0].State != recovery.Committed {
			t.Fatalf("%v %s", err, out)
		}
		b, out, err = batchCLI("", "recover", b.ID, "--confirm", b.Digest)
		if err != nil || b.Status != recovery.Recovered {
			t.Fatalf("%v %s", err, out)
		}
		assertFile(0, "disconnect", "original")
	})
	for _, stage := range []string{"fleet_dispatched", "fleet_responded", "fleet_recorded", "fleet_repair_dispatched", "fleet_repair_responded"} {
		t.Run(stage, func(t *testing.T) {
			b := prepareBatch(stage)
			_, out, err := batchCLI(stage, "apply", b.ID, "--confirm", b.Digest)
			if strings.Contains(stage, "repair") {
				if err != nil {
					t.Fatalf("%v %s", err, out)
				}
				_, out, err = batchCLI(stage, "recover", b.ID, "--confirm", b.Digest)
			}
			assertRecoveryFaultExit(t, err, out)
			b, out, err = batchCLI("", "inspect", b.ID)
			if err != nil {
				t.Fatalf("%v %s", err, out)
			}
			if !strings.Contains(stage, "repair") && b.Outcomes[1].Dispatched {
				t.Fatal("later target dispatched after controller crash")
			}
			if _, _, err = batchCLI("", "apply", b.ID, "--confirm", b.Digest); err == nil {
				t.Fatal("crashed apply resumed")
			}
			if stage == "fleet_dispatched" {
				assertFile(0, stage, "original")
				b, out, err = batchCLI("", "recover", b.ID, "--confirm", b.Digest)
				if err != nil || b.Status != recovery.Recovered {
					t.Fatalf("cancellation: %v %s", err, out)
				}
				entry := b.Plan.Entries[0].Operation
				if _, err = cli(containers[1], "", "apply", entry.ID, "--confirm", entry.Digest); err == nil {
					t.Fatal("late apply ran after cancellation")
				}
				return
			}
			b, out, err = batchCLI("", "recover", b.ID, "--confirm", b.Digest)
			if err != nil || b.Status != recovery.Recovered {
				t.Fatalf("%v %s", err, out)
			}
			assertFile(0, stage, "original")
			assertFile(1, stage, "original")
		})
	}
	t.Run("fresh_target_conflict_stops_rollout", func(t *testing.T) {
		b := prepareBatch("conflict")
		write(containers[1], "/lab/conflict", []byte("external writer"))
		if _, _, err := batchCLI("", "apply", b.ID, "--confirm", b.Digest); err == nil {
			t.Fatal("stale target applied")
		}
		assertFile(0, "conflict", "external writer")
		assertFile(1, "conflict", "original")
	})
	t.Run("target_refuses_plan_outside_its_rules", func(t *testing.T) {
		writePlans("refused")
		b, _ := json.Marshal(map[string]any{"requests": []recovery.FleetPrepareRequest{{Host: "host0", Changes: []recovery.Change{{Action: "replace", Path: "/etc/hostname", Content: "owned"}}}}})
		write(controller, "/state/batch.json", b)
		out, err := cli(controller, "", "fleet", "prepare", "--request", "/state/batch.json")
		if err == nil || !bytes.Contains(out, []byte(recovery.CodePrepareRefused)) || !bytes.Contains(out, []byte("remote_diagnostics")) {
			t.Fatalf("target-side refusal not typed: %v %s", err, out)
		}
		if got := strings.TrimSpace(string(must("exec", containers[1], "cat", "/etc/hostname"))); got == "owned" {
			t.Fatal("refused plan changed the target")
		}
	})
	t.Run("target_policy_gates_controller_requests", func(t *testing.T) {
		defer write(containers[1], "/root/.cvkeharness/config.yaml", targetYAML)
		for policy, code := range map[string]string{"": recovery.CodeLocalApproval, "deny": recovery.CodePolicyDenied} {
			write(containers[1], "/root/.cvkeharness/config.yaml", targetYAMLWith(policy))
			writePlans("gated")
			out, err := cli(controller, "", "fleet", "prepare", "--request", "/state/batch.json")
			if err == nil || !bytes.Contains(out, []byte(code)) {
				t.Fatalf("remote.mutations %q: prepare not refused with %s: %v %s", policy, code, err, out)
			}
			if code == recovery.CodeLocalApproval && !bytes.Contains(out, []byte("remote.mutations: allow")) {
				t.Fatalf("ask refusal does not explain delegation: %s", out)
			}
			assertFile(0, "gated", "original")
		}
	})
	t.Run("typed_diagnostics_on_live_target", func(t *testing.T) {
		write(containers[1], "/lab/fingerprint", []byte("fingerprinted content"))
		d, out, err := diag("diag-fingerprint", "host0", "/lab/fingerprint")
		if err != nil || d.Status != recovery.FleetOK || d.File == nil || !d.File.Exists || d.File.Bytes != 21 || bytes.Contains(out, []byte("fingerprinted content")) {
			t.Fatalf("fingerprint %v %s", err, out)
		}
		want := strings.Fields(string(must("exec", containers[1], "sha256sum", "/lab/fingerprint")))[0]
		if d.File.SHA256 != want || d.File.Mode != 0o600 {
			t.Fatalf("fingerprint %+v, want sha256 %s mode 0600", d.File, want)
		}
		if d, out, err = diag("diag-fingerprint", "host0", "/etc/shadow"); err == nil || d.Status != recovery.FleetFailed || d.Code != recovery.CodeDiagFailed || d.File != nil {
			t.Fatalf("fingerprint outside the target's roots %v %s", err, out)
		}
		// The lab targets run no systemd: the live answer is the typed
		// "unsupported" status, never a guess.
		for _, args := range [][]string{{"diag-service", "host1", "sshd.service"}, {"diag-logs", "host1", "sshd.service", "--lines", "20"}} {
			if d, out, err = diag(args...); err == nil || d.Status != recovery.FleetRefused || d.Code != recovery.CodeUnsupported || d.Host != "host1" {
				t.Fatalf("%v on a non-systemd target: %v %s", args, err, out)
			}
		}
		if _, out, err = diag("diag-service", "host1", "sshd.service;id"); err == nil {
			t.Fatalf("hostile unit accepted: %s", out)
		}
	})
	t.Run("soak_gate_passes_between_hosts", func(t *testing.T) {
		b := prepareBatch("soak", recovery.FleetRollout{SoakSeconds: 1, HealthFiles: true})
		start := time.Now()
		b, out, err := batchCLI("", "apply", b.ID, "--confirm", b.Digest)
		if err != nil || b.Status != recovery.Committed || b.Outcomes[0].Health != recovery.HealthPassed || time.Since(start) < time.Second {
			t.Fatalf("%v %s", err, out)
		}
		assertFile(0, "soak", "changed")
		assertFile(1, "soak", "changed")
	})
	t.Run("soak_gate_drift_on_first_host_halts_before_second", func(t *testing.T) {
		b := prepareBatch("drift", recovery.FleetRollout{SoakSeconds: 6, HealthFiles: true})
		type result struct {
			b   recovery.FleetBatch
			out []byte
			err error
		}
		done := make(chan result, 1)
		go func() {
			b, out, err := batchCLI("", "apply", b.ID, "--confirm", b.Digest)
			done <- result{b, out, err}
		}()
		// During host0's soak, another writer changes the applied file.
		deadline := time.Now().Add(20 * time.Second)
		for {
			if got, _ := docker(nil, "exec", containers[1], "cat", "/lab/drift"); string(got) == "changed" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("host0 was never applied")
			}
			time.Sleep(100 * time.Millisecond)
		}
		write(containers[1], "/lab/drift", []byte("drifted"))
		r := <-done
		if r.err == nil {
			t.Fatalf("rollout continued past a failed health gate: %s", r.out)
		}
		b, out, err := batchCLI("", "inspect", b.ID)
		if err != nil || b.Status != recovery.FleetStopped || b.Outcomes[0].Health != recovery.HealthFailed || b.Outcomes[0].Rollout != recovery.RolloutHaltedAt || b.Outcomes[1].Dispatched || b.Outcomes[1].Rollout != recovery.RolloutNotStarted {
			t.Fatalf("%v %s", err, out)
		}
		if !strings.Contains(b.Summary, "halted at: host0 (health failed); not started: host1") {
			t.Fatalf("summary %q", b.Summary)
		}
		assertFile(1, "drift", "original")
		// The drifted file is a conflicting writer: recovery preserves it.
		if _, _, err = batchCLI("", "recover", b.ID, "--confirm", b.Digest); err == nil {
			t.Fatal("recovery overwrote the drifted file")
		}
		assertFile(0, "drift", "drifted")
	})
	t.Run("soak_gate_uncertain_service_halts_and_recovers", func(t *testing.T) {
		// No systemd on the lab targets: the unit probe is uncertain.
		b := prepareBatch("uncertain", recovery.FleetRollout{SoakSeconds: 1, HealthUnit: "sshd.service"})
		if _, out, err := batchCLI("", "apply", b.ID, "--confirm", b.Digest); err == nil {
			t.Fatalf("uncertain health gate passed: %s", out)
		}
		b, out, err := batchCLI("", "inspect", b.ID)
		if err != nil || b.Outcomes[0].Health != recovery.HealthUncertain || b.Outcomes[1].Dispatched {
			t.Fatalf("%v %s", err, out)
		}
		assertFile(0, "uncertain", "changed")
		assertFile(1, "uncertain", "original")
		b, out, err = batchCLI("", "recover", b.ID, "--confirm", b.Digest)
		if err != nil || b.Status != recovery.Recovered {
			t.Fatalf("reverse-order recovery after a halt: %v %s", err, out)
		}
		assertFile(0, "uncertain", "original")
	})
	t.Run("aggregate_budget", func(t *testing.T) {
		writePlans("budget")
		cfg.Recovery.Fleet.Limits.MaxBytes = 20
		saveConfig()
		if _, _, err := batchCLI("", "prepare", "--request", "/state/batch.json"); err == nil {
			t.Fatal("aggregate bytes exceeded")
		}
		assertFile(0, "budget", "original")
		assertFile(1, "budget", "original")
		cfg.Recovery.Fleet.Limits = recovery.DefaultFleetLimits()
		saveConfig()
	})
	t.Run("wrong_host_key_and_executor_identity", func(t *testing.T) {
		entry := prepareBatch("identity").Plan.Entries[0].Operation
		saved := cfg.Recovery.Fleet.Hosts[0]
		// Point host0 at host1 but retain host0's exact pinned identity/key.
		cfg.Recovery.Fleet.Hosts[0].Address = cfg.Recovery.Fleet.Hosts[1].Address
		saveConfig()
		if _, _, err := batchCLI("", "prepare", "--request", "/state/batch.json"); err == nil {
			t.Fatal("wrong server host key accepted")
		}
		cfg.Recovery.Fleet.Hosts[0] = saved
		saveConfig()
		out, err := cli(containers[1], "", "--expect-target", cfg.Recovery.Fleet.Hosts[1].ExpectedTarget, "apply", entry.ID, "--confirm", entry.Digest)
		if err == nil || !bytes.Contains(out, []byte("executor identity")) {
			t.Fatalf("target-side identity guard missing %v %s", err, out)
		}
		// The dispatcher's guard: a request naming another executor is
		// refused before the engine acts.
		out, err = docker(nil, "exec", "-e", "SSH_ORIGINAL_COMMAND=cvke-fleet/1 apply "+cfg.Recovery.Fleet.Hosts[1].ExpectedTarget+" "+entry.ID+" "+entry.Digest, containers[1], "/usr/local/bin/cvkeharness", "recovery", "fleet-dispatch")
		if err == nil || !bytes.Contains(out, []byte(recovery.CodeTargetMismatch)) {
			t.Fatalf("dispatcher identity guard missing %v %s", err, out)
		}
		assertFile(0, "identity", "original")
		assertFile(1, "identity", "original")
	})
	t.Run("rollback_conflict_and_durable_repair_limit", func(t *testing.T) {
		b := prepareBatch("repair")
		b, out, err := batchCLI("", "apply", b.ID, "--confirm", b.Digest)
		if err != nil {
			t.Fatalf("%v %s", err, out)
		}
		write(containers[2], "/lab/repair", []byte("external writer"))
		for i := 0; i < 2; i++ {
			if _, _, err = batchCLI("", "recover", b.ID, "--confirm", b.Digest); err == nil {
				t.Fatal("conflict lost")
			}
		}
		_, out, err = batchCLI("", "recover", b.ID, "--confirm", b.Digest)
		if err == nil || !bytes.Contains(out, []byte("repair-attempt limit")) {
			t.Fatalf("budget %v %s", err, out)
		}
		b, out, err = batchCLI("", "inspect", b.ID)
		if err != nil || b.Outcomes[1].Repairs != 2 || b.Outcomes[0].Repairs != 0 {
			t.Fatalf("%v %s", err, out)
		}
		assertFile(0, "repair", "changed")
		assertFile(1, "repair", "external writer")
	})
}
