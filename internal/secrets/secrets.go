package secrets

// Mask returns s with every recognized secret replaced by a redaction marker.
// It must be idempotent and safe on arbitrary (including multiline) text.
//
// PLACEHOLDER(S1-03): currently returns s unchanged.
func Mask(s string) string { return s }

// PolicyTrigger reports whether s contains a high-confidence literal secret
// that must escalate policy (data.credential_access). It is deliberately
// narrower than Mask so routine diffs and URLs are not hard-denied.
//
// PLACEHOLDER(S1-03): currently always false.
func PolicyTrigger(s string) bool { return false }

// IsCredentialTarget reports whether path (absolute or relative, already
// cleaned and symlink-resolved by the caller) names a credential store such
// as ~/.ssh, ~/.aws, ~/.cvkeharness, *.pem or /proc/*/environ, matched by
// normalized path segments rather than substrings.
//
// PLACEHOLDER(S1-03): currently always false.
func IsCredentialTarget(path string) bool { return false }
