// Package authority is the single in-process trust boundary for grant
// minting and consumption, effective policy load and policy hash, secret
// resolution and security audit emission.
//
// Plan section 2.3. Callers depend only on the Authority interface so the
// v2.1 out-of-process broker (plan section 6) can replace the in-process
// implementation without refactoring them.
//
// Threat model (plan 2.3): grants defend against Tier A confined children,
// imports and out-of-band edits of the state database; they do not defend
// against approved Tier B same-UID or root commands.
//
// This scaffold defines only the interface and types. S1-05 implements it:
// the 0600 HMAC-SHA256 key under the state dir, length-prefixed grant
// encoding and digest, grant tables (registered via state.Store.Migrate),
// PR_SET_DUMPABLE=0 on Linux, and the journald / 0600 JSONL audit mirror.
package authority
