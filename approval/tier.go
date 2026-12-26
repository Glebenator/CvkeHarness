// Computes the required approval tier and selects the target for typed confirmation.

package approval

import (
	"encoding/hex"
	"slices"
	"strconv"
	"strings"

	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/securitypolicy"
)

func MinimumTier(card EffectCard) Tier {
	if environmentRequiresTier2(card.Target.Environment) {
		return Tier2
	}
	if card.Tainted() && !card.TaintShownOnly {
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
	if hasHighRiskEffect(card) {
		return Tier2
	}
	if hasCriticalPathMutation(card) {
		return Tier2
	}
	if len(card.Effects) == 0 && len(card.Changes) == 0 && card.Reversibility == ReversibilityUnknown {
		return Tier2
	}
	if card.Reversibility == Irreversible {
		return Tier2
	}
	return Tier1
}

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
	minSalientVisible = 3
	maxSalientBytes   = 64
)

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

const (
	RankSystemPath = 5
	RankRemote     = 4
	RankElsewhere  = 3
	RankLocal      = 1
)

var systemRoots = []string{
	"/etc", "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/boot", "/var", "/root",
	"/dev", "/proc", "/sys", "/run", "/system", "/library", "/applications", "/private",
	"/volumes", "/nix", "/snap",
}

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

func Tier2Reasons(card EffectCard) []string {
	var reasons []string
	prod, suspicious := ClassifyEnvironment(card.Target.Environment)
	if prod {
		reasons = append(reasons, "PROD target")
	}
	if suspicious {
		reasons = append(reasons, "suspicious environment label")
	}
	if card.Tainted() && !card.TaintShownOnly {
		reasons = append(reasons, "tainted session")
	}
	if !isVerifiedReadOnly(card) {
		if hasDestructiveDelete(card) {
			reasons = append(reasons, "destructive delete")
		}
		if hasStatefulChange(card) {
			reasons = append(reasons, "stateful change")
		}
		if hasPrivilegeEscalation(card) {
			reasons = append(reasons, "privilege escalation")
		}
		if hasEffectSetting(card, securitypolicy.SettingCredentialAccess) {
			reasons = append(reasons, "credential access")
		}
		if hasEffectSetting(card, securitypolicy.SettingScheduledChanges) {
			reasons = append(reasons, "scheduled change")
		}
		if hasCriticalPathMutation(card) {
			reasons = append(reasons, "critical system path")
		}
		if len(card.Effects) == 0 && len(card.Changes) == 0 && card.Reversibility == ReversibilityUnknown {
			reasons = append(reasons, "unclassified action")
		}
		if card.Reversibility == Irreversible {
			reasons = append(reasons, "irreversible action")
		}
	}
	if len(reasons) == 0 && card.Tier >= Tier2 {
		reasons = append(reasons, "escalated by policy")
	}
	return reasons
}

func environmentRequiresTier2(env string) bool {
	prod, suspicious := ClassifyEnvironment(env)
	return prod || suspicious
}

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

func hasEffectSetting(card EffectCard, setting string) bool {
	for _, eff := range card.Effects {
		if eff.Setting == setting {
			return true
		}
	}
	return false
}

func hasPrivilegeEscalation(card EffectCard) bool {
	if card.Reversibility == Reversible || card.Reversibility == Recoverable {
		return false
	}
	return hasEffectSetting(card, securitypolicy.SettingPrivilegeEscalation)
}

func hasHighRiskEffect(card EffectCard) bool {
	return hasPrivilegeEscalation(card) ||
		hasEffectSetting(card, securitypolicy.SettingCredentialAccess) ||
		hasEffectSetting(card, securitypolicy.SettingScheduledChanges)
}

func hasCriticalPathMutation(card EffectCard) bool {
	if card.DryRun || card.Reversibility == Reversible || card.Reversibility == Recoverable {
		return false
	}
	for _, ch := range card.Changes {
		if RiskRank(ch.Subject, ch.Kind == ChangeRemote) == RankSystemPath {
			return true
		}
	}
	return false
}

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
