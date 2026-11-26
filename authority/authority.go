package authority

import (
	"context"
	"time"

	"github.com/glebenator/cvkeharness/securitypolicy"
)

// Authority is the trust seam every privileged decision goes through.
// Implementations must be safe for concurrent use.
type Authority interface {
	// Policy returns the current immutable effective policy snapshot. Its
	// Hash is the config-scoped policy_hash (S1-02) that grants and jobs pin.
	Policy() securitypolicy.EffectivePolicy

	// ScopeDigest returns the keyed HMAC digest of scope bound to the
	// current policy hash: the exact thing an approval would authorize. It
	// is deterministic for an identical scope and policy, so the agent loop
	// can show it on the approval card (approval.Request.GrantDigest) before
	// the operator decides, and it equals the Digest of the Grant that
	// MintGrant then returns for that scope.
	ScopeDigest(ctx context.Context, scope GrantScope) (string, error)

	// RecordMAC authenticates application records under a caller-owned,
	// versioned domain distinct from all grant purposes.
	RecordMAC(ctx context.Context, domain string, fields [][]byte) ([]byte, error)

	// VerifyRecordMAC compares the record authenticator in constant time.
	VerifyRecordMAC(ctx context.Context, domain string, fields [][]byte, mac []byte) (bool, error)

	// MintGrant records a single-use grant for exactly scope after a human
	// approval. TTL must be positive and no longer than MaxGrantTTL. The
	// implementation binds the current policy hash itself.
	MintGrant(ctx context.Context, scope GrantScope, ttl time.Duration) (Grant, error)

	// ConsumeGrant atomically consumes an unexpired grant whose binding
	// matches scope exactly and the current policy hash, reporting whether
	// one existed. Rows failing HMAC verification are never consumed.
	ConsumeGrant(ctx context.Context, scope GrantScope) (bool, error)

	// RevokeGrant retires the grant with this ID so it can never be
	// consumed: the caller minted it and the action it was minted for did
	// not consume it (the reviewed state drifted, the run failed or was
	// cancelled). The row is re-signed in its consumed state and the ID
	// joins the in-memory spent set. Revoking an unknown, expired or
	// already consumed grant is a no-op. Revocation only ever tightens, so
	// it proceeds even when ctx is already cancelled.
	RevokeGrant(ctx context.Context, grantID string) error

	// ResolveSecret resolves a secret_ref (env://, file://, exec://,
	// keychain://; syntax owned by S1-04). The value must never be logged,
	// persisted or rendered.
	ResolveSecret(ctx context.Context, ref string) (string, error)

	// Audit mirrors a security audit event and reports any delivery error.
	Audit(ctx context.Context, event AuditEvent) error
}

// GrantScope is everything an approval is bound to (plan 2.3). Two scopes
// match only if every field is byte-identical.
type GrantScope struct {
	// AnalyzerVersion is the version of the classifier that produced the
	// effects, so a classifier change invalidates outstanding grants.
	AnalyzerVersion string
	// ActionKind is the tool name (or "shell").
	ActionKind string
	// Host and Principal identify where and as whom the action runs.
	Host      string
	Principal string
	// Cwd is the working directory the action resolves relative paths from.
	Cwd string
	// EffectDigest is a digest of the declared effects.
	EffectDigest string
	// Payload is the exact action payload (tool arguments or command).
	Payload []byte
}

// Grant is a minted approval.
type Grant struct {
	ID string
	// Digest is the scope digest (see Authority.ScopeDigest): the HMAC
	// binding of scope + policy hash, identical for every grant of the same
	// action under the same policy. It is not the row MAC.
	Digest    string
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// AuditEvent is one security-relevant event. All string fields are masked
// by the implementation before they reach any sink.
type AuditEvent struct {
	Time time.Time `json:"time"`
	// Kind is a dotted event name such as "grant.minted", "grant.consumed",
	// "grant.tamper", "approval.decided", "policy.loaded" or "tool.denied".
	// Use the Audit constants. Each text field is capped at 4 KiB
	// bytes, with a truncation marker, after masking.
	Kind       string `json:"kind"`
	ActionKind string `json:"action_kind,omitempty"`
	Target     string `json:"target,omitempty"`
	// Decision is the policy or approval outcome, when applicable.
	Decision string `json:"decision,omitempty"`
	Reason   string `json:"reason,omitempty"`
	GrantID  string `json:"grant_id,omitempty"`
	// Tier and Channel record, for approval.decided, the confirmation tier
	// the broker enforced and which broker decided ("cli", "queue", ...).
	Tier    string `json:"tier,omitempty"`
	Channel string `json:"channel,omitempty"`
}
