// Package authority is the single in-process trust boundary for grant
// minting and consumption, effective policy load and policy hash, secret
// resolution and security audit emission. Callers use the Authority
// interface so a future out-of-process broker can replace the implementation.
//
// Threat model (plan 2.3): defends against Tier A confined children, imports,
// and out-of-band file edits—not approved Tier B same-UID/root commands
// (cross-UID isolation is v2.1). Any same-UID actor able to edit state.db can
// also read authority.key beside it, so the grant HMAC protects only against
// writers that cannot read the key: Tier A children confined away from
// ~/.cvkeharness, imported or restored databases, and edits made without
// the key.
//
// Grants are single-use with a maximum lifetime of 15 minutes. Authority
// issues no reusable session grants. Grants are verified against the current
// config-scoped policy hash at consumption. Grant.Digest and
// Authority.ScopeDigest are the keyed scope digest, identical for every
// approval of the same action under the same policy, so the approval card
// can show it before the operator decides. The row MAC is separate: it
// authenticates the row's lifecycle fields, including the consumed flag, and
// changes when the grant is spent.
//
// Restoring a previously authentic unspent row is a rollback that SQLite
// and the MAC cannot detect. Each process therefore also remembers the
// grants it consumed until they expire, shared by every Authority opened on
// the same state path, and refuses such a row with a grant.tamper event.
// Grants issued by an earlier process stay valid, since an operator may
// approve queued work in one process for a daemon to consume in another.
// The residual is a restore of state.db across a process restart within the
// grant TTL: the new process has no memory of the spend and accepts the
// restored row once.
//
// Startup should call HardenProcess (main does) before loading the key or
// secrets. Audit uses journald on Linux and falls back to an owner-only
// append-mode JSONL file on any journal error and on other platforms.
// Readers of journald should filter on both _PID and _EXE. Text fields are
// masked, neutralized and capped at 4 KiB. Explicit Audit calls report
// errors. The automatic grant.minted, grant.consumed and grant.tamper events
// are emitted after the database transaction, detached from the caller's
// cancellation, so a sink failure cannot leave the caller uncertain about
// whether a grant was issued or spent; a lost event is counted by
// AuditFailureReporter.
package authority
