package scheduler

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/state"
)

const pinDomain = "scheduler/job-pins/v1"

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
		[]byte(value(j.ToolAllowlist)), []byte(j.Schedule), []byte(value(j.ProbeSpec))}
}

func value(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// CheckPins verifies the stored record and compares it with the prompt and
// effective policy that would be used by this run.
func (j Job) CheckPins(ctx context.Context, auth authority.Authority) (PinStatus, error) {
	if j.PromptDigest == nil || j.PinnedPolicyHash == nil || j.ToolAllowlist == nil || len(j.pinMAC) == 0 {
		return PinsIntegrityFailed, nil
	}
	ok, err := auth.VerifyRecordMAC(ctx, pinDomain, j.pinFields(), j.pinMAC)
	if err != nil {
		return "", err
	}
	if !ok {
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
		tool_allowlist=?,pin_mac=?,updated_at=? WHERE id=?`,
		digest, hash, allowlist, mac, s.now().UnixNano(), j.ID)); err != nil {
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
	return s.db.InTx(ctx, func(tx *state.Tx) error {
		j, err := idle(ctx, tx, reviewed.ID)
		if err != nil {
			return err
		}
		if j.Definitions != reviewed.Definitions || !j.UpdatedAt.Equal(reviewed.UpdatedAt) ||
			!slices.Equal(j.pinMAC, reviewed.pinMAC) || !slices.EqualFunc(j.pinFields(), reviewed.pinFields(), slices.Equal[[]byte]) {
			return errors.New("job changed during review; run jobs repin again")
		}
		if _, err := nextRun(j.Schedule, s.now()); err != nil {
			return err
		}
		return s.writePins(ctx, tx, j, names, auth)
	})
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
