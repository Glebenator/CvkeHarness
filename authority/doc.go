// Package authority is the single in-process trust boundary for grant
// minting and consumption, effective policy load and policy hash, secret
// resolution and security audit emission. Callers use the Authority
// interface so a future out-of-process broker can replace the implementation.
//
// Threat model (plan 2.3): defends against Tier A confined children, imports,
// and out-of-band file edits—not approved Tier B same-UID/root commands
// (cross-UID isolation is v2.1).
//
// Grants are single-use with a maximum lifetime of 15 minutes. Authority
// issues no reusable session grants. Grants are verified against the current
// config-scoped policy hash at consumption. The row MAC authenticates the
// consumed flag and changes when the grant is spent. Restoring a previously
// authentic unspent row is a rollback that SQLite and the MAC cannot detect.
//
// Linux startup should call HardenProcess before loading the key or secrets.
// Audit uses journald on Linux and an owner-only append-mode JSONL file
// when no journal socket is listening or on other platforms. Readers of
// journald should filter on both _PID and _EXE. Explicit Audit calls report
// errors. The automatic mint and consume events are best effort after the
// database commit, so a sink failure cannot leave the caller uncertain
// about whether a grant was issued or spent.
package authority
