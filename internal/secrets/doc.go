// Package secrets detects and masks secret material.
//
// Plan section 2.4: Mask (broad scrubber applied centrally at the SQLite
// store, logger, prompt dump and UI boundaries, never per call site) versus
// PolicyTrigger (narrow, high-confidence literal secrets that escalate
// policy), plus the canonical IsCredentialTarget path matcher.
//
// The function signatures in secrets.go are the contract other packages
// compile against today. Their bodies are PLACEHOLDERS that S1-03 replaces;
// grep for PLACEHOLDER(S1-03). state.Store already routes every write
// through Mask, so S1-03 does not need to touch state/ to enforce masking
// at the persistence boundary.
package secrets
