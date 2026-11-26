// Package config loads and validates the operator configuration in
// ~/.cvkeharness/config.yaml: the security selection, the two model bindings
// (Primary and Fast/Advisor, with Fast falling back to Primary when unset),
// connections, sandbox mode, env_passthrough hygiene, and secret_ref values
// (env://, file://, exec://, keychain://).
//
// Plan sections 2.1, 2.2, 2.4, and 2.7. Configuration is only ever read from
// the operator's config directory (~/.cvkeharness): never from the repository or
// working directory, and no repo-local .env ingestion (plan section 1
// anti-patterns). On Unix, the directory must be a real owner-owned 0700
// directory, the config file a real, single-link owner-owned 0600 file, and
// every directory above them owned by root or the operator and not
// group/other-writable (see trust.go). The checks are made on what is
// actually opened: a descriptor-relative, no-follow walk (internal/safefs)
// and fstat of the open file. On Windows, configuration privacy relies on
// the profile ACL and file:// secret resolution is disabled. Unattended
// runs always require confinement. env_passthrough is judged by
// internal/proc.ValidatePassthrough alone; exec:// helpers run through
// internal/proc (trust verdict, sanitized environment, group kill).
package config
