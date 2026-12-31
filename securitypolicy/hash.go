// Hashes the resolved security policy and tracks untrusted roots.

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

func (p EffectivePolicy) WithUntrustedRoots(roots []string) EffectivePolicy {
	if len(roots) == 0 {
		return p
	}
	roots = slices.Clone(roots)
	slices.Sort(roots)
	p.untrustedRoots = slices.Compact(roots)
	p.Hash = chainHash("cvkeharness/taint.untrusted_roots/v1", p.Hash, p.untrustedRoots...)
	return p
}

func (p EffectivePolicy) WithReviewer(identity string) EffectivePolicy {
	if p.AutoReview() {
		p.Hash = chainHash("cvkeharness/reviewer/v1", p.Hash, identity)
	}
	return p
}

func chainHash(domain, previous string, values ...string) string {
	h := sha256.New()
	for _, value := range append([]string{domain, previous}, values...) {
		writeLen(h, len(value))
		h.Write([]byte(value))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (p EffectivePolicy) UntrustedRoots() []string { return slices.Clone(p.untrustedRoots) }
