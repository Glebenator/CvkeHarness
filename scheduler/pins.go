package scheduler

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/termui"
	"github.com/glebenator/cvkeharness/state"
)

const pinDomain = "scheduler/job-pins/v2"

type PinStatus string

const (
	PinsCurrent         PinStatus = "current"
	PinsIntegrityFailed PinStatus = "needs repin (integrity check failed)"
	PinsPromptChanged   PinStatus = "needs repin (prompt digest mismatch)"
	PinsPolicyChanged   PinStatus = "needs repin (policy hash mismatch)"
)

// CurrentPromptDigest returns the SHA-256 digest of the exact stored prompt.
func (j Job) CurrentPromptDigest() string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(j.Prompt)))
}

func (j Job) pinFields() [][]byte {
	return [][]byte{[]byte(j.ID), []byte(value(j.PromptDigest)), []byte(value(j.PinnedPolicyHash)),
		[]byte(value(j.ToolAllowlist)), []byte(j.Schedule), []byte(value(j.ProbeSpec)), []byte(strconv.FormatBool(j.pinEnabled))}
}

func value(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func (j Job) verifyPinMAC(ctx context.Context, auth authority.Authority) (bool, error) {
	if j.PromptDigest == nil || j.PinnedPolicyHash == nil || j.ToolAllowlist == nil || len(j.pinMAC) == 0 {
		return false, nil
	}
	return auth.VerifyRecordMAC(ctx, pinDomain, j.pinFields(), j.pinMAC)
}

// CheckPins verifies the stored record and compares it with the prompt and
// effective policy that would be used by this run.
func (j Job) CheckPins(ctx context.Context, auth authority.Authority) (PinStatus, error) {
	ok, err := j.verifyPinMAC(ctx, auth)
	if err != nil {
		return "", err
	}
	if !ok || (j.ProbeSpec != nil && j.Probe == nil) {
		return PinsIntegrityFailed, nil
	}
	if j.CurrentPromptDigest() != *j.PromptDigest {
		return PinsPromptChanged, nil
	}
	if auth.Policy().Hash != *j.PinnedPolicyHash {
		return PinsPolicyChanged, nil
	}
	return PinsCurrent, nil
}

func (j Job) PinnedTools() ([]string, error) {
	var names []string
	if err := json.Unmarshal([]byte(value(j.ToolAllowlist)), &names); err != nil || names == nil {
		return nil, errors.New("invalid pinned tool list")
	}
	return names, nil
}

// Ensure pinned text is stored byte-for-byte without bypassing state masking.
func validatePinnedText(prompt string) error {
	if strings.TrimSpace(prompt) == "" || len(prompt) > 1<<20 || secrets.Mask(prompt) != prompt {
		return errors.New("provide a nonempty prompt of at most 1 MiB without secrets")
	}
	return nil
}

func (s *Store) writePins(ctx context.Context, tx *state.Tx, j Job, names []string, auth authority.Authority) error {
	if err := validatePinnedText(j.Prompt); err != nil {
		return err
	}
	names = slices.Clone(names)
	slices.Sort(names)
	names = slices.Compact(names)
	if names == nil {
		names = []string{}
	}
	list, err := json.Marshal(names)
	if err != nil {
		return err
	}
	digest, hash, allowlist := j.CurrentPromptDigest(), auth.Policy().Hash, string(list)
	j.PromptDigest, j.PinnedPolicyHash, j.ToolAllowlist = &digest, &hash, &allowlist
	mac, err := auth.RecordMAC(ctx, pinDomain, j.pinFields())
	if err != nil {
		return err
	}
	if err := one(tx.Exec(ctx, `UPDATE scheduler_jobs SET prompt_digest=?,pinned_policy_hash=?,
		tool_allowlist=?,pin_mac=?,probe_spec=?,pause_reason=NULL,updated_at=? WHERE id=?`,
		digest, hash, allowlist, mac, valueOrNull(j.ProbeSpec), s.now().UnixNano(), j.ID)); err != nil {
		return err
	}
	stored, err := scanJob(tx.QueryRow(ctx, `SELECT `+jobColumns+` FROM scheduler_jobs WHERE id=?`, j.ID))
	if err != nil {
		return err
	}
	status, err := stored.CheckPins(ctx, auth)
	if err != nil {
		return err
	}
	if status != PinsCurrent {
		return errors.New("cannot store job pins without altering protected data")
	}
	return nil
}

// Repin replaces pins for the exact definition reviewed by the operator.
func (s *Store) Repin(ctx context.Context, reviewed Job, names []string, auth authority.Authority) error {
	return s.repin(ctx, reviewed, names, nil, false, auth)
}

// RepinProbe replaces or removes the probe as part of the same pin update.
func (s *Store) RepinProbe(ctx context.Context, reviewed Job, names []string, probe *ProbeSpec, auth authority.Authority) error {
	spec, err := encodeProbe(probe)
	if err != nil {
		return err
	}
	return s.repin(ctx, reviewed, names, spec, true, auth)
}

func valueOrNull(s *string) any {
	if s == nil {
		return nil
	}
	return *s
}

func (s *Store) repin(ctx context.Context, reviewed Job, names []string, spec *string, replaceProbe bool, auth authority.Authority) error {
	return s.db.InTx(ctx, func(tx *state.Tx) error {
		j, err := idle(ctx, tx, reviewed.ID)
		if err != nil {
			return err
		}
		if j.Definitions != reviewed.Definitions || j.PauseReason != reviewed.PauseReason || !j.UpdatedAt.Equal(reviewed.UpdatedAt) ||
			!slices.Equal(j.pinMAC, reviewed.pinMAC) || !slices.EqualFunc(j.pinFields(), reviewed.pinFields(), slices.Equal[[]byte]) {
			return errors.New("job changed during review; run jobs repin again")
		}
		if _, err := nextRun(j.Schedule, s.now()); err != nil {
			return err
		}
		if replaceProbe {
			j.ProbeSpec = spec
		} else if j.ProbeSpec != nil {
			status, err := j.CheckPins(ctx, auth)
			if err != nil {
				return err
			}
			if status == PinsIntegrityFailed {
				return errors.New("probe integrity check failed; supply a replacement probe or remove it explicitly")
			}
		}
		// A damaged record cannot establish the operator's enable setting.
		// Repair it in a paused state so an explicit resume is required.
		valid, err := j.verifyPinMAC(ctx, auth)
		if err != nil {
			return err
		}
		if !valid {
			j.pinEnabled = false
			if err := one(tx.Exec(ctx, `UPDATE scheduler_jobs SET enabled=0 WHERE id=?`, j.ID)); err != nil {
				return err
			}
		}
		return s.writePins(ctx, tx, j, names, auth)
	})
}

// Pause with a new MAC only if the stored record still authenticates. An
// invalid definition loses its old MAC so a later edit to enabled alone
// cannot restore the previously runnable state.
func pauseForPinRefusal(ctx context.Context, tx *state.Tx, c Claim, reason ErrorCode, now int64) error {
	var mac []byte
	if c.pinAuthority != nil {
		j, err := scanJob(tx.QueryRow(ctx, `SELECT `+jobColumns+` FROM scheduler_jobs WHERE id=?`, c.Job.ID))
		if err != nil {
			return err
		}
		ok, err := j.verifyPinMAC(ctx, c.pinAuthority)
		if err != nil {
			return err
		}
		if ok {
			j.pinEnabled = false
			mac, err = c.pinAuthority.RecordMAC(ctx, pinDomain, j.pinFields())
			if err != nil {
				return err
			}
		}
	}
	return one(tx.Exec(ctx, `UPDATE scheduler_jobs SET enabled=0,pin_mac=?,pause_reason=?,updated_at=? WHERE id=?`,
		mac, reason, now, c.Job.ID))
}

func (p PinStatus) Refusal() error {
	switch p {
	case PinsCurrent:
		return nil
	case PinsPromptChanged:
		return runRefusal{CodePromptMismatch, string(p)}
	case PinsPolicyChanged:
		return runRefusal{CodePinPolicy, string(p)}
	default:
		return runRefusal{CodePinIntegrity, string(PinsIntegrityFailed)}
	}
}

type runRefusal struct {
	code   ErrorCode
	reason string
}

func (e runRefusal) Error() string { return e.reason }

// IsRunRefusal reports whether err carries a closed scheduler reason.
func IsRunRefusal(err error) bool {
	var refusal runRefusal
	return errors.As(err, &refusal)
}

// RunNowPinned queues a manual run only when the job's pins are current: a
// run queued on stale pins could not start and would block jobs repin.
func (s *Store) RunNowPinned(ctx context.Context, id string, auth authority.Authority) (string, error) {
	job, err := s.Get(ctx, id)
	if err != nil {
		return "", err
	}
	status, err := job.CheckPins(ctx, auth)
	if err != nil {
		return "", err
	}
	if status != PinsCurrent {
		why := map[PinStatus]string{PinsPolicyChanged: "policy changed", PinsPromptChanged: "prompt changed",
			PinsIntegrityFailed: "integrity check failed"}[status]
		return "", fmt.Errorf("Refused: %s needs repin (%s). Run cvkeharness jobs repin %s first.", termui.SanitizeLine(job.Name), why, job.ID)
	}
	return s.RunNow(ctx, id)
}
