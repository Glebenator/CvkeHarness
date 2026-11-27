// Captures SSH transport fingerprints, builds fixed ssh argv, and invokes remote fleet executors.

package recovery

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"time"

	"github.com/glebenator/cvkeharness/internal/proc"
)

func fleetAsset(path string, executable bool) (Fingerprint, error) {
	p, err := parentFor(path)
	if err != nil {
		return Fingerprint{}, err
	}
	defer p.Close()
	limit := int64(1 << 20)
	if executable {
		limit = 64 << 20
	}
	f, _, err := readRegular(p, filepath.Base(path), limit)
	if err != nil {
		return f, err
	}
	if !f.Exists || f.Mode&0022 != 0 {
		return f, fmt.Errorf("fleet transport asset is missing or writable by another principal")
	}
	if executable {
		if f.Mode&0111 == 0 {
			return f, fmt.Errorf("fleet SSH executable is not executable")
		}
	} else if f.Mode&0077 != 0 {
		return f, fmt.Errorf("fleet credentials/known-hosts must be private (0600 or stricter)")
	}
	return f, nil
}
func captureFleetHost(h FleetHost) (FleetHostPlan, error) {
	p := FleetHostPlan{Config: h}
	var err error
	p.SSHBinary, err = fleetAsset(h.SSHBinary, true)
	if err != nil {
		return p, err
	}
	p.Identity, err = fleetAsset(h.IdentityFile, false)
	if err != nil {
		return p, err
	}
	p.KnownHosts, err = fleetAsset(h.KnownHostsFile, false)
	return p, err
}

const FleetExitAnswer = 3

func fleetSSHArguments(h FleetHost, c FleetCommand) ([]string, error) {
	if c.validate() != nil || (c.Verb != FleetIdentity && c.Target != h.ExpectedTarget) {
		return nil, fmt.Errorf("invalid remote fleet request")
	}
	args := []string{"-F", "none", "-T", "-a", "-x", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no", "-o", "VerifyHostKeyDNS=no", "-o", "GlobalKnownHostsFile=/dev/null", "-o", "UserKnownHostsFile=" + h.KnownHostsFile, "-o", "HostKeyAlias=" + h.ExpectedTarget, "-o", "IdentityAgent=none", "-o", "IdentitiesOnly=yes", "-o", "CertificateFile=none", "-o", "PreferredAuthentications=publickey", "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no", "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ClearAllForwardings=yes", "-o", "PermitLocalCommand=no", "-o", "ProxyCommand=none", "-o", "ProxyJump=none", "-o", "ConnectionAttempts=1", "-o", "ConnectTimeout=5", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2", "-i", h.IdentityFile, "-p", strconv.Itoa(h.Port), "-l", h.User, "--", h.Address, c.String()}
	return args, nil
}

func callFleetSSH(ctx context.Context, private string, h FleetHostPlan, c FleetCommand, payload []byte) (FleetResponse, error) {
	current, err := captureFleetHost(h.Config)
	if err != nil {
		return FleetResponse{}, err
	}
	if current != h {
		return FleetResponse{}, fmt.Errorf("fleet transport executable, key or known-hosts changed")
	}
	args, err := fleetSSHArguments(h.Config, c)
	if err != nil {
		return FleetResponse{}, err
	}
	if len(payload) > FleetMaxPayload {
		return FleetResponse{}, fmt.Errorf("fleet request payload exceeds %d bytes", FleetMaxPayload)
	}
	run := fixedCommand{tier: proc.TierB, timeout: time.Duration(h.Config.TimeoutSeconds) * time.Second, private: private, stdoutCap: FleetMaxResponse, extraEnv: []string{"SSH_ASKPASS_REQUIRE=never"}, answerCodes: []int{FleetExitAnswer}}
	if payload != nil {
		run.stdin = payload
	}
	stdout, err := run.run(ctx, h.Config.SSHBinary, args...)
	if err != nil {
		return FleetResponse{}, fmt.Errorf("fixed SSH fleet %s failed or disconnected: %w", c.Verb, err)
	}
	var r FleetResponse
	d := json.NewDecoder(bytes.NewReader(stdout))
	d.DisallowUnknownFields()
	if err = d.Decode(&r); err != nil {
		return FleetResponse{}, fmt.Errorf("invalid target executor response")
	}
	if err = d.Decode(new(any)); err != io.EOF {
		return FleetResponse{}, fmt.Errorf("unexpected trailing target response")
	}
	return r, nil
}
