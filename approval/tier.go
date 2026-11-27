package approval

import (
	"encoding/hex"
	"slices"
	"strconv"
	"strings"

	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/securitypolicy"
)

// MinimumTier derives the plan 2.7 floor Tier for card from its verified
// metadata alone, independent of card.Tier.
//
// Rules (plan 2.7):
//   - Tier 2: PROD target environment (after normalization), a suspicious
//     environment label (one that contains anything but printable ASCII, or
//     that normalization would change), destructive delete (effect or
//     change), stateful change, any taint provenance, or irreversible /
//     unknown reversibility on anything that is not Tier 0.
//   - Tier 0: verified read-only execution only. The card must carry caller
//     verified evidence (Confined or DryRun), at least one Effect, and only
//     read-class Effects (commands.read). Confined cards must have no
//     Changes; DryRun cards may list the Changes they preview, including
//     removals and stateful rows: a dry run changes nothing, so its
//     evidence wins over the rows it previews (the destructive and stateful
//     rules apply to the action, and a dry run's effects are read-class
//     only). Never PROD, tainted or irreversible.
//   - Tier 1: reversible or recoverable untainted mutations.
//
// Zero values of every field select the strict interpretation.
func MinimumTier(card EffectCard) Tier {
	if environmentRequiresTier2(card.Target.Environment) {
		return Tier2
	}
	if card.Tainted() {
		return Tier2
	}
	if isVerifiedReadOnly(card) {
		return Tier0
	}
	if hasDestructiveDelete(card) {
		return Tier2
	}
	if hasStatefulChange(card) {
		return Tier2
	}
	if card.Reversibility != Reversible && card.Reversibility != Recoverable {
		return Tier2
	}
	return Tier1
}

// EffectiveTier returns the confirmation Tier a Broker must enforce for card.
// Brokers may raise a request's tier to satisfy MinimumTier, never lower it.
func EffectiveTier(card EffectCard) Tier {
	floor := MinimumTier(card)
	proposed := card.Tier
	if proposed < Tier0 {
		proposed = Tier0
	}
	if proposed > Tier2 {
		proposed = Tier2
	}
	if proposed > floor {
		return proposed
	}
	return floor
}

const (
	// minSalientVisible is the minimum number of visible (non-space)
	// characters a Tier 2 confirmation string must have.
	minSalientVisible = 3
	// maxSalientBytes bounds how much an operator is asked to re-type.
	maxSalientBytes = 64
)

// reservedConfirmations are tokens an operator might type out of habit at
// any prompt. A confirmation string equal to one of them (case-insensitive)
// would turn Tier 2 back into a single-word approval.
var reservedConfirmations = map[string]bool{
	"a": true, "y": true, "n": true, "q": true, "ok": true, "no": true,
	"yes": true, "yep": true, "yeah": true, "yup": true, "sure": true,
	"okay": true, "approve": true, "approved": true, "accept": true,
	"allow": true, "confirm": true, "confirmed": true, "continue": true,
	"proceed": true, "go": true, "run": true, "do": true, "true": true,
	"false": true, "reject": true, "deny": true, "cancel": true,
	"abort": true, "quit": true, "exit": true, "stop": true, "none": true,
	"null": true, "nil": true, "redacted": true,
}

// SalientTarget returns the string an operator must re-type to confirm a
// Tier 2 action, or "" when no acceptable string exists. An empty return
// means the request cannot be approved from an interactive prompt at all.
//
// Verified recovery operations use their digest-bound label. Otherwise the
// operator re-types the highest-risk target the
// action mutates or contacts, so a decoy ("rm ./scratch /srv/prod/db",
// "echo ok > ./note && curl ... attacker.example") cannot be confirmed by
// naming its mildest part. Targets are every Change subject and the target
// of every Effect other than a plain read (commands.read), ranked by
// RiskRank and, within a rank, destructive or stateful first, then in card
// order (see Targets). The pick is the first acceptable target of the
// highest rank present; when none at that rank can be re-typed, the only
// fallback is Target.Host (the machine the action runs on, never a
// model-chosen decoy), and "" when the host is not acceptable either.
// A card with no targets at all falls back to Target.Host the same way.
// card.SalientTarget is a hint only: it never changes the pick. The tool
// or action name is never used. The prompt states how many other targets
// the action has (see Targets), and the Tier 2 card lists them all.
//
// A candidate (after trimming surrounding spaces) is acceptable only if:
//   - it is printable ASCII (no controls, escapes, invisible or format
//     characters, combining marks or non-ASCII confusables), with no '"' or
//     '\' and no run of two or more spaces, so it reads unambiguously;
//   - it has at least 3 visible characters and at most 64 bytes;
//   - secret masking leaves it unchanged (it contains no secret);
//   - it is not a reserved shortcut token (a, y, yes, n, no, approve, ...).
func SalientTarget(card EffectCard) string {
	if label := card.Operation.label(); label != "" {
		return label
	}
	targets := rankedTargets(card)
	if len(targets) > 0 {
		top := targets[0].rank
		for _, t := range targets {
			if t.rank == top && acceptableSalient(t.name) {
				return t.name
			}
		}
	}
	if host := strings.TrimSpace(card.Target.Host); acceptableSalient(host) {
		return host
	}
	return ""
}

// Targets returns the distinct targets card's action mutates or contacts,
// highest risk first (the order SalientTarget picks from). The Tier 2 card
// lists them and the prompt counts the ones not re-typed.
func Targets(card EffectCard) []string {
	ranked := rankedTargets(card)
	out := make([]string, 0, len(ranked)+1)
	if label := card.Operation.label(); label != "" {
		out = append(out, label)
	}
	for _, t := range ranked {
		out = append(out, t.name)
	}
	return out
}

// Risk ranks, highest first (see RiskRank).
const (
	RankSystemPath = 5
	RankRemote     = 4
	RankElsewhere  = 3
	RankLocal      = 1
)

// systemRoots are the roots whose subtree counts as a critical or system
// path for the re-type rule (compared case-insensitively). Application and
// data roots such as /srv, /opt and /home rank with other paths outside
// the working directory (RankElsewhere): above any ./ path, below the OS.
var systemRoots = []string{
	"/etc", "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/boot", "/var", "/root",
	"/dev", "/proc", "/sys", "/run", "/system", "/library", "/applications", "/private",
	"/volumes", "/nix", "/snap",
}

// RiskRank ranks one target for the re-type rule:
//   - RankSystemPath: "/", "~" or "~/", a path under a system root (/etc,
//     /usr, /var, /System, /Library, ...), or any glob;
//   - RankRemote: a remote host or network destination (remote is set for
//     a ChangeRemote subject or the target of a network.* or remote.*
//     effect) that is not a local path;
//   - RankElsewhere: any other absolute or home path (outside the working
//     directory: /srv, /opt, /home, ~/x, ...), a ".../" shortened path, a
//     "../" path, and named objects (services, packages, containers);
//   - RankLocal: a path inside the working directory ("./x", ".").
func RiskRank(target string, remote bool) int {
	s := strings.TrimSpace(target)
	lower := strings.ToLower(s)
	switch {
	case strings.ContainsAny(s, "*?["):
		return RankSystemPath
	case s == "/" || s == "~" || s == "~/":
		return RankSystemPath
	case strings.HasPrefix(s, "/"):
		for _, root := range systemRoots {
			if lower == root || strings.HasPrefix(lower, root+"/") {
				return RankSystemPath
			}
		}
		return RankElsewhere
	case s == "." || strings.HasPrefix(s, "./"):
		return RankLocal
	case strings.HasPrefix(s, "~/"), strings.HasPrefix(s, ".../"), s == "..", strings.HasPrefix(s, "../"):
		return RankElsewhere
	case remote:
		return RankRemote
	}
	return RankElsewhere
}

func TouchesSystemPath(card EffectCard) bool {
	for _, t := range rankedTargets(card) {
		if t.rank == RankSystemPath {
			return true
		}
	}
	return false
}

type rankedTarget struct {
	name   string
	rank   int
	severe bool
}

func rankedTargets(card EffectCard) []rankedTarget {
	var out []rankedTarget
	index := map[string]int{}
	add := func(name string, remote, severe bool) {
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		rank := RiskRank(name, remote)
		if i, ok := index[name]; ok {
			out[i].rank = max(out[i].rank, rank)
			out[i].severe = out[i].severe || severe
			return
		}
		index[name] = len(out)
		out = append(out, rankedTarget{name: name, rank: rank, severe: severe})
	}
	for _, ch := range card.Changes {
		add(ch.Subject, ch.Kind == ChangeRemote, ch.Stateful || isDestructiveChangeAction(ch.Action))
	}
	for _, eff := range card.Effects {
		if eff.Setting == securitypolicy.SettingReadCommands {
			continue
		}
		remote := strings.HasPrefix(eff.Setting, "network.") || strings.HasPrefix(eff.Setting, "remote.")
		add(eff.Target, remote, destructiveSetting(eff.Setting))
	}
	slices.SortStableFunc(out, func(a, b rankedTarget) int {
		if a.rank != b.rank {
			return b.rank - a.rank
		}
		switch {
		case a.severe && !b.severe:
			return -1
		case b.severe && !a.severe:
			return 1
		}
		return 0
	})
	return out
}

func destructiveSetting(setting string) bool {
	switch setting {
	case securitypolicy.SettingFileDelete, securitypolicy.SettingDatabaseDestructive, securitypolicy.SettingRawDeviceAccess:
		return true
	}
	return false
}

func acceptableSalient(s string) bool {
	if len(s) > maxSalientBytes {
		return false
	}
	visible := 0
	prevSpace := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == ' ':
			if prevSpace {
				return false
			}
			prevSpace = true
			continue
		case c < 0x21 || c > 0x7E, c == '"', c == '\\':
			return false
		}
		prevSpace = false
		visible++
	}
	if visible < minSalientVisible {
		return false
	}
	if reservedConfirmations[strings.ToLower(s)] {
		return false
	}
	return secrets.Mask(s) == s
}

// Tier2Reasons explains in plain words why card requires Tier 2 confirmation.
func Tier2Reasons(card EffectCard) []string {
	var reasons []string
	prod, suspicious := ClassifyEnvironment(card.Target.Environment)
	if prod {
		reasons = append(reasons, "PROD target")
	}
	if suspicious {
		reasons = append(reasons, "suspicious environment label")
	}
	if card.Tainted() {
		reasons = append(reasons, "tainted session")
	}
	if !isVerifiedReadOnly(card) {
		if hasDestructiveDelete(card) {
			reasons = append(reasons, "destructive delete")
		}
		if hasStatefulChange(card) {
			reasons = append(reasons, "stateful change")
		}
		switch card.Reversibility {
		case Reversible, Recoverable:
		case Irreversible:
			reasons = append(reasons, "irreversible action")
		default:
			reasons = append(reasons, "cannot be undone automatically")
		}
	}
	if len(reasons) == 0 && card.Tier >= Tier2 {
		reasons = append(reasons, "escalated by policy")
	}
	return reasons
}

// environmentRequiresTier2 reports whether env is a PROD label or a label
// that cannot be classified safely.
func environmentRequiresTier2(env string) bool {
	prod, suspicious := ClassifyEnvironment(env)
	return prod || suspicious
}

// ClassifyEnvironment normalizes env and reports whether it names a
// production environment and whether it is suspicious.
//
// An environment label is operator configuration, so anything other than
// printable ASCII with single interior spaces is suspicious: escapes,
// controls, zero-width / format characters and non-ASCII confusables could
// make "pr​od" or a fullwidth "ｐｒｏｄ" display like PROD while not
// matching it. The PROD check runs on the label with every non-ASCII and
// non-printable rune removed, so hidden characters cannot split the word.
func ClassifyEnvironment(env string) (prod, suspicious bool) {
	trimmed := strings.TrimSpace(env)
	if trimmed == "" {
		return false, false
	}
	var visible strings.Builder
	prevSpace := false
	for _, r := range trimmed {
		switch {
		case r == ' ':
			if prevSpace {
				suspicious = true
			}
			prevSpace = true
			visible.WriteRune(r)
			continue
		case r < 0x21 || r > 0x7E:
			suspicious = true
			prevSpace = false
			continue
		}
		prevSpace = false
		visible.WriteRune(r)
	}
	return isProdLabel(strings.ToLower(visible.String())), suspicious
}

// isProdLabel matches prod, production, prd and live as words (optionally
// followed by digits, as in prod2), and words ending in prod/production
// (euprod), except negations such as non-prod, nonprod, pre-prod, preprod
// and pre-production.
func isProdLabel(lower string) bool {
	tokens := strings.FieldsFunc(lower, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	})
	for i, tok := range tokens {
		base := strings.TrimRight(tok, "0123456789")
		negated := i > 0 && (tokens[i-1] == "non" || tokens[i-1] == "pre")
		switch {
		case base == "prod" || base == "production" || base == "prd" || base == "live":
			if !negated {
				return true
			}
		case strings.HasSuffix(base, "prod") || strings.HasSuffix(base, "production"):
			if !negated && !strings.HasPrefix(base, "non") && !strings.HasPrefix(base, "pre") {
				return true
			}
		}
	}
	return false
}

func hasDestructiveDelete(card EffectCard) bool {
	for _, eff := range card.Effects {
		if destructiveSetting(eff.Setting) {
			return true
		}
	}
	for _, ch := range card.Changes {
		if isDestructiveChangeAction(ch.Action) {
			return true
		}
	}
	return false
}

func isDestructiveChangeAction(action string) bool {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "delete", "remove", "rm", "purge", "drop", "truncate", "wipe", "destroy", "format":
		return true
	default:
		return false
	}
}

func hasStatefulChange(card EffectCard) bool {
	for _, ch := range card.Changes {
		if ch.Stateful {
			return true
		}
	}
	return false
}

// isVerifiedReadOnly reports whether card qualifies for Tier 0: verified
// confinement or dry-run evidence and only read-class effects.
func isVerifiedReadOnly(card EffectCard) bool {
	if !card.Confined && !card.DryRun {
		return false
	}
	if len(card.Effects) == 0 {
		return false
	}
	if len(card.Changes) > 0 && !card.DryRun {
		return false
	}
	switch card.Reversibility {
	case ReversibilityUnknown, Reversible, Recoverable:
	default:
		return false
	}
	for _, eff := range card.Effects {
		if eff.Setting != securitypolicy.SettingReadCommands {
			return false
		}
	}
	return true
}

// OperationBinding describes a single reviewed recovery operation or fleet
// batch. Only trusted manifest readers may attach it to a card.
type OperationBinding struct {
	Digest string `json:"digest"`
	Batch  bool   `json:"batch,omitempty"`
}

func (b *OperationBinding) label() string {
	if b == nil || len(b.Digest) != 64 || strings.ToLower(b.Digest) != b.Digest {
		return ""
	}
	if _, err := hex.DecodeString(b.Digest); err != nil {
		return ""
	}
	prefix := "op-"
	if b.Batch {
		prefix = "batch-"
	}
	label := prefix + b.Digest[:8]
	if !acceptableSalient(label) {
		return ""
	}
	return label
}

func operationPaths(card EffectCard) string {
	paths := make(map[string]struct{})
	for _, change := range card.Changes {
		if change.Kind == ChangeFile {
			paths[change.Subject] = struct{}{}
		}
	}
	if len(paths) == 1 {
		return "1 path"
	}
	return strconv.Itoa(len(paths)) + " paths"
}
