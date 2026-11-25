// Package config loads, validates, and migrates the operator configuration in
// ~/.cvkeharness/config.yaml: the security selection, the two model bindings
// (Primary and Fast/Advisor, with Fast falling back to Primary when unset),
// connections, sandbox mode, env_passthrough hygiene, and secret_ref values
// (env://, file://, exec://, keychain://).
//
// Plan sections 2.1, 2.2, 2.4, and 2.7. Configuration is only ever read from
// the operator's config directory (~/.cvkeharness): never from the repository or
// working directory, and no repo-local .env ingestion (plan section 1
// anti-patterns). On Unix, the directory must be owner-owned 0700 and the
// config file owner-owned 0600.
package config
