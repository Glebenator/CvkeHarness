package securitypolicy

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"slices"
	"strconv"
)

const policyHashDomain = "cvkeharness/policy_hash/v1"

// policyHash computes the config-scoped policy_hash of a migrated, normalized
// and validated selection. It covers exactly the operator's configuration:
// profile (with its bundle revision), every override and every list entry.
//
// It deliberately excludes the classifier, the setting catalogue, display
// text and any iteration order, so a binary upgrade that leaves the
// operator's config and the shipped profile defaults unchanged keeps the
// hash (pinned jobs and grants survive), while any operator edit changes it.
// A legacy selection hashes the same as its migrated equivalent.
//
// Encoding: SHA-256 over a domain tag followed by length-prefixed fields,
// with overrides and lists in sorted order. Output is lowercase hex.
func policyHash(s *Selection) string {
	h := sha256.New()
	field := func(value string) {
		writeLen(h, len(value))
		h.Write([]byte(value))
	}
	field(policyHashDomain)
	field(string(s.Profile))
	field(strconv.Itoa(bundleRevision[s.Profile]))

	ids := sortedKeys(s.Overrides)
	writeLen(h, len(ids))
	for _, id := range ids {
		field(id)
		field(s.Overrides[id])
	}

	listIDs := sortedKeys(s.Lists)
	writeLen(h, len(listIDs))
	for _, id := range listIDs {
		entries := slices.Clone(s.Lists[id])
		slices.Sort(entries)
		entries = slices.Compact(entries)
		field(id)
		writeLen(h, len(entries))
		for _, entry := range entries {
			field(entry)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func writeLen(h hash.Hash, n int) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(n))
	h.Write(buf[:])
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}
