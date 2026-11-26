// Package memory keeps target-scoped operational reference data in SQLite.
// Memory describes what was true earlier; it never authorises an action.
// Only current-epoch receipts can satisfy safety preconditions. Authorization
// code must never consult this package or use remembered text as a receipt.
//
// Clean agent facts and findings are active/unverified for 7 days and 1 day,
// respectively. Playbooks and cautions are candidate/unverified for 30 days
// and 7 days. Demote saves agent input as candidate/untrusted. Operator
// confirmation requires a current, authentic item and preserves its expiry.
// Operator-authored items have no automatic expiry.
//
// MACs authenticate fields against writes made without the authority key.
// Replaying a previously authentic row or deleting rows is outside what a
// per-row MAC detects. Target IDs must be pinned by session configuration
// wherever possible; target labels resolve only by an exact environment match.
package memory
