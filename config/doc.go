// Package config loads and validates the operator configuration in
// ~/.cvkeharness: the security selection, the two model bindings (Primary
// and Fast/Advisor), connections and secret_ref values (env://, file://,
// exec://, keychain://).
//
// Plan section 2.4. Configuration is only ever read from the operator's
// config directory: never from the repository or working directory, and no
// repo-local .env ingestion (plan section 1 anti-patterns). The directory
// must be owner-owned 0700 and config files 0600. Implemented by S1-04.
package config
