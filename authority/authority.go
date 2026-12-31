// Defines the authority interface and the data for grant scopes and audit events.

package authority

import (
	"context"
	"time"

	"github.com/glebenator/cvkeharness/securitypolicy"
)

type Authority interface {
	Policy() securitypolicy.EffectivePolicy

	ScopeDigest(ctx context.Context, scope GrantScope) (string, error)

	RecordMAC(ctx context.Context, domain string, fields [][]byte) ([]byte, error)

	VerifyRecordMAC(ctx context.Context, domain string, fields [][]byte, mac []byte) (bool, error)

	MintGrant(ctx context.Context, scope GrantScope, ttl time.Duration) (Grant, error)

	ConsumeGrant(ctx context.Context, scope GrantScope) (bool, error)

	RevokeGrant(ctx context.Context, grantID string) error

	ResolveSecret(ctx context.Context, ref string) (string, error)

	Audit(ctx context.Context, event AuditEvent) error
}

type GrantScope struct {
	AnalyzerVersion string
	ActionKind      string
	Host            string
	Principal       string
	Cwd             string
	EffectDigest    string
	Payload         []byte
}

type Grant struct {
	ID        string
	Digest    string
	IssuedAt  time.Time
	ExpiresAt time.Time
}

type AuditEvent struct {
	Time       time.Time `json:"time"`
	Kind       string    `json:"kind"`
	ActionKind string    `json:"action_kind,omitempty"`
	Target     string    `json:"target,omitempty"`
	Decision   string    `json:"decision,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	GrantID    string    `json:"grant_id,omitempty"`
	Tier       string    `json:"tier,omitempty"`
	Channel    string    `json:"channel,omitempty"`
}
