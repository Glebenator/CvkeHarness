package memory

import (
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/targetid"
	"github.com/glebenator/cvkeharness/internal/termui"
)

const (
	MaxBodyBytes       = 4096
	MaxQueryBytes      = 512
	MaxItemsPerTarget  = 64
	MaxItems           = 2048
	MaxTargets         = 256
	DefaultRecallBytes = 8192
	ProvenanceLabel    = "operational_memory"
)

type Kind string

const (
	Fact     Kind = "fact"
	Playbook Kind = "playbook"
	Finding  Kind = "finding"
	Caution  Kind = "caution"
)

func (k Kind) Valid() bool { return k.ttl() > 0 }

func (k Kind) ttl() time.Duration {
	switch k {
	case Fact, Caution:
		return 7 * 24 * time.Hour
	case Finding:
		return 24 * time.Hour
	case Playbook:
		return 30 * 24 * time.Hour
	default:
		return 0
	}
}

type Status string
type Trust string

const (
	Active    Status = "active"
	Candidate Status = "candidate"
	Retired   Status = "retired"

	Verified   Trust = "verified"
	Unverified Trust = "unverified"
	Untrusted  Trust = "untrusted"
)

// Target is an operator-enrolled identity. ID and Environment are immutable.
type Target struct {
	ID          string `json:"target_id"`
	Environment string `json:"environment"`
	Label       string `json:"label"`
}

type TargetRef struct {
	ID          string
	Environment string
	Label       string
}

type TargetInspection struct {
	generation            int64
	itemsDigest, itemsMAC string
	Target
	MACValid bool `json:"mac_valid"`
	Usable   bool `json:"usable"`
	// Sealed reports that the target's item set passed its integrity check;
	// filled by Store.Targets.
	Sealed bool `json:"sealed"`
}

type Source string

const (
	Operator Source = "operator_cli"
	Agent    Source = "agent_tool"
)

type Provenance struct {
	Source    Source `json:"source"`
	SessionID string `json:"session_id"`
	Taint     string `json:"taint"`
}

type Item struct {
	ID          string     `json:"id"`
	TargetID    string     `json:"target_id"`
	Environment string     `json:"environment"`
	Kind        Kind       `json:"kind"`
	Body        string     `json:"body"`
	Provenance  Provenance `json:"provenance"`
	Status      Status     `json:"status"`
	Trust       Trust      `json:"trust"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	Digest      string     `json:"digest"`
	MAC         string     `json:"mac"`
}

// Inspection preserves stored fields, including invalid claims, for operator
// diagnostics. Live and the effective classifications are the assessed values.
type Inspection struct {
	Item
	MACValid bool `json:"mac_valid"`
	// TargetSealed reports that the item's target passed its integrity
	// check (the sealed set of the target's items).
	TargetSealed    bool   `json:"target_sealed"`
	Live            bool   `json:"live"`
	Reason          string `json:"reason"`
	EffectiveStatus Status `json:"effective_status"`
	EffectiveTrust  Trust  `json:"effective_trust"`
}

type WriteRequest struct {
	Target     TargetRef
	Kind       Kind
	Text       string
	Provenance Provenance
	// Demote is set by the session taint tracker. A non-empty provenance
	// taint also demotes the write, regardless of this flag.
	Demote bool
}

type WriteResult struct {
	Inspection
	Masked  bool `json:"masked"`
	Changed bool `json:"changed"`
}

type ListOptions struct {
	TargetID string
	Kind     Kind
	All      bool
}

type RetrieveOptions struct {
	Kind     Kind
	Query    string
	MaxBytes int
}

type Recall struct {
	Target    Target
	Items     []Item
	Prompt    string
	Reason    string
	Truncated bool
}

var (
	itemID = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// ValidateText checks the model-facing body bounds before policy evaluation.
func ValidateText(s string) error {
	if len(s) > MaxBodyBytes || !utf8.ValidString(s) || strings.TrimSpace(termui.Sanitize(s)) == "" {
		return errors.New("memory: text must be non-empty valid UTF-8 within 4096 bytes")
	}
	return nil
}

func validLine(s string, maxBytes int) bool {
	return s != "" && len(s) <= maxBytes && s == strings.TrimSpace(s) && termui.SanitizeLine(s) == s
}

func validEnvironment(s string) bool { return targetid.ValidEnvironment(s) }

func (t Target) valid() bool {
	return targetid.ValidID(t.ID) && validEnvironment(t.Environment) && validLine(t.Label, 128)
}

func sanitizeBody(s string) (string, bool) {
	masked := secrets.Mask(s)
	safe := termui.Sanitize(masked)
	final := secrets.Mask(safe)
	return final, masked != s || final != safe
}
