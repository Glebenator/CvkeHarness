//go:build linux && (amd64 || arm64)

// Runs the Linux SSH rollback supervisor loop that enforces timed leases and restores configs.

package recovery

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"time"

	"github.com/glebenator/cvkeharness/internal/proc"
)

func (e *Engine) SuperviseSSH(ctx context.Context, s SSHService) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("managed SSH supervisor requires root")
	}
	if err := s.validate(); err != nil {
		return err
	}
	if _, _, err := sshClock(); err != nil {
		return err
	}
	root, err := e.privateRoot()
	if err != nil {
		return err
	}
	dir, err := childPrivateDirectory(root, "ssh-guard-"+s.Name, true)
	root.Close()
	if err != nil {
		return err
	}
	defer dir.Close()
	guardUnlock, err := lockDirectory(dir)
	if err != nil {
		return fmt.Errorf("another SSH supervisor owns this instance: %w", err)
	}
	defer guardUnlock()
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	self, err := sshProcess(os.Getpid(), executable)
	if err != nil {
		return err
	}
	binary, _, err := sshFile(executable, 64<<20)
	if err != nil {
		return err
	}
	lease := SSHLease{Config: s, Guard: SSHGuardIdentity{Process: self, Executable: executable, Binary: binary}}
	unlock, err := e.locked()
	if err != nil {
		return err
	}
	locked := true
	defer func() {
		if locked {
			unlock()
		}
	}()
	_, pendingRaw, err := e.journal.guard(ctx, e.target, s.Name)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	var restoring *Operation
	if len(pendingRaw) != 0 {
		var ref SSHPending
		if err = json.Unmarshal(pendingRaw, &ref); err != nil {
			return fmt.Errorf("invalid persistent SSH deadline: %w", err)
		}
		op, err := e.Inspect(ctx, ref.ID)
		if err != nil {
			return err
		}
		if op.Digest != ref.Digest || op.Plan.SSH == nil || op.Plan.SSH.Config != s {
			return fmt.Errorf("pending SSH plan does not match this supervisor")
		}
		if op.Status == Committed || op.Status == Recovered {
			if err = e.journal.clearGuard(ctx, e.target, s.Name, pendingRaw); err != nil {
				return err
			}
			pendingRaw = nil
		} else {
			if op.Status == RecoveryFailed {
				return fmt.Errorf("prior SSH restoration failed; resolve the recorded conflict and run recovery before restarting this supervisor")
			}
			op, err = e.rollbackSSH(ctx, op, nil)
			if err != nil {
				return err
			}
			restoring = &op
		}
	}
	if _, err = sshInputs(s); err != nil {
		return err
	}
	_, config, err := sshFile(s.ConfigPath, 64<<10)
	if err != nil {
		return err
	}
	port, err := parseManagedSSHConfig(s, config)
	if err != nil {
		return err
	}
	if err = e.validateSSHConfig(ctx, s, s.ConfigPath); err != nil {
		return err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	env, cleanupTemp, err := subprocessEnv(proc.TierB, e.assets)
	if err != nil {
		return err
	}
	defer cleanupTemp()
	command := exec.CommandContext(ctx, s.Binary, "-D", "-e", "-f", s.ConfigPath)
	command.Env = env.Vars
	command.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	listener := proc.Harden(proc.TierB, command)
	if err = listener.Start(); err != nil {
		return err
	}
	exited := make(chan error, 1)
	go func() { exited <- listener.Wait() }()
	reaped := false
	defer func() {
		if !reaped {
			_ = listener.Kill()
			select {
			case <-exited:
			case <-time.After(3 * time.Second):
			}
		}
	}()
	lease.Master, err = sshProcess(command.Process.Pid, s.Binary)
	if err != nil {
		return err
	}
	if err = sshPortReady(ctx, lease.Master, s, port); err != nil {
		return err
	}
	if restoring != nil {
		if port != restoring.Plan.SSH.OldPort {
			return fmt.Errorf("restored SSH listener port differs from original")
		}
		if err = e.save(ctx, restoring, Recovered, ""); err != nil {
			return err
		}
		if err = e.journal.clearGuard(ctx, e.target, s.Name, pendingRaw); err != nil {
			return err
		}
	}
	heartbeat := func() error {
		_, now, err := sshClock()
		if err != nil {
			return err
		}
		lease.HeartbeatNS = now
		data, err := json.Marshal(lease)
		if err != nil {
			return err
		}
		return e.journal.putGuard(ctx, e.target, s.Name, data)
	}
	if err = heartbeat(); err != nil {
		return err
	}
	unlock()
	locked = false
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-exited:
			reaped = true
			return fmt.Errorf("managed SSH listener exited; init must restart supervisor for pending recovery: %v", err)
		case <-ticker.C:
			_, raw, err := e.journal.guard(ctx, e.target, s.Name)
			if err != nil {
				return err
			}
			if len(raw) != 0 {
				var ref SSHPending
				if err = json.Unmarshal(raw, &ref); err != nil {
					return err
				}
				boot, now, err := sshClock()
				if err != nil {
					return err
				}
				if boot != ref.Boot || now >= ref.DeadlineNS {
					unlock, err := e.locked()
					if err == nil {
						err = e.sshGuardTick(ctx, &lease)
						unlock()
						if err != nil {
							return err
						}
					}
				}
			}
			if err = heartbeat(); err != nil {
				return err
			}
		}
	}
}

func (e *Engine) sshGuardTick(ctx context.Context, lease *SSHLease) error {
	_, raw, err := e.journal.guard(ctx, e.target, lease.Config.Name)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return nil
	}
	var ref SSHPending
	if err = json.Unmarshal(raw, &ref); err != nil {
		return err
	}
	op, err := e.Inspect(ctx, ref.ID)
	if err != nil {
		return err
	}
	if op.Digest != ref.Digest || op.Plan.SSH == nil || op.Plan.SSH.Config != lease.Config {
		return fmt.Errorf("SSH watchdog pending binding changed")
	}
	if op.Status == Committed || op.Status == Recovered {
		return e.journal.clearGuard(ctx, e.target, lease.Config.Name, raw)
	}
	if op.Status == RecoveryFailed {
		return nil
	}
	boot, now, err := sshClock()
	if err != nil {
		return err
	}
	if boot != ref.Boot || now >= ref.DeadlineNS {
		recoveryCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		_, err := e.rollbackSSH(recoveryCtx, op, lease)
		if err != nil {
			return nil
		}
	}
	return nil
}
