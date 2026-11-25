// Package state is the single SQLite database (pure-Go modernc.org/sqlite)
// that every v2 subsystem persists to.
//
// Plan sections 2.3 (grants, lean SQLite-only memory) and 2.4 (secrets.Mask
// enforced centrally at the store).
//
// Contracts:
//   - Open creates the database 0600 inside a 0700 directory, in WAL mode
//     with an immediate-lock transaction default. Existing databases must
//     carry the CvkeHarness application ID and supported schema version.
//   - Each owning package declares its tables as a Migration with its own
//     Domain and calls Store.Migrate after Open. Domains are versioned
//     independently in schema_migrations, so parallel tasks never edit a
//     shared schema file. Steps are append-only: never edit or reorder a
//     released step, add a new one.
//   - Every write (Store.Exec and Tx.Exec) passes its string and []byte
//     arguments through maskArg, the single write-path hook, which applies
//     secrets.Mask. Exec masks all arguments, including WHERE values.
//     Use digests or IDs for lookup keys and bind values as arguments.
//     Query and QueryRow accept a single read statement and leave its
//     lookup arguments intact.
//   - Values that must round-trip byte-exactly (HMAC keys, digests) must
//     not look like secrets; authority stores digests, never raw payloads.
package state
