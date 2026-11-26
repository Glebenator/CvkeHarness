package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/termui"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

// maxTaintSources bounds the per-session taint record; once it is nearly
// full one marker entry stands for every later source.
const maxTaintSources = 32

const probeTaintSource = "scheduled_probe"

// TaintCall is what a TaintLock sees about one tool call.
type TaintCall struct {
	Tool    string
	Args    json.RawMessage
	Effects []sp.Effect
	// Taint is the session's taint record so far (oldest first).
	Taint []approval.TaintSource
	// Unattended is true when no operator can be prompted.
	Unattended bool
}

// TaintLock is the seam for the post-taint lock (plan 2.6, S3-06). The loop
// consults it for every tool call after the policy verdict and before
// authorization. It may only make the decision stricter: the loop enforces
// the strictest of the policy decision and the returned one, so a lock can
// escalate allow to ask or anything to deny, never relax a decision.
//
// New installs the default lock (see the package doc) unless
// Options.TaintLock replaces it or Options.NoTaintLock removes it.
type TaintLock interface {
	Gate(ctx context.Context, call TaintCall, decision sp.Decision) (sp.Decision, string)
}

// effectClass is how the post-taint lock treats one effect setting.
type effectClass int

const (
	classMutating   effectClass = iota // escalated; also every setting not listed below
	classRead                          // unaffected: reading more is how the operator investigates
	classMemory                        // unaffected: the memory layer demotes tainted writes
	classNetwork                       // escalated: egress can carry session data out
	classRemote                        // escalated: runs on another host with the operator's credentials
	classSchedule                      // escalated: outlives the session
	classPrivilege                     // escalated
	classCredential                    // escalated
)

// lockClasses classifies the catalogue's decision settings for the lock, in
// the catalogue's own grouping. A setting missing here (a new one, or a
// non-decision setting) counts as mutating: the lock fails closed.
var lockClasses = map[string]effectClass{
	// Commands
	sp.SettingReadCommands:    classRead,
	sp.SettingUnknownCommands: classMutating,
	sp.SettingScriptExecution: classMutating,
	// Filesystem
	sp.SettingFileCreate:    classMutating,
	sp.SettingFileOverwrite: classMutating,
	sp.SettingFileAppend:    classMutating,
	sp.SettingFileDelete:    classMutating,
	// System
	sp.SettingPrivilegeEscalation: classPrivilege,
	sp.SettingServiceChanges:      classMutating,
	sp.SettingPackageChanges:      classMutating,
	sp.SettingRawDeviceAccess:     classMutating,
	// Network and remote
	sp.SettingNetworkAccess:       classNetwork,
	sp.SettingRemoteRead:          classRemote,
	sp.SettingRemoteMutation:      classRemote,
	sp.SettingCloudChanges:        classRemote,
	sp.SettingContainerChanges:    classMutating,
	sp.SettingDatabaseDestructive: classMutating,
	// Autonomy
	sp.SettingScheduledChanges: classSchedule,
	// Data
	sp.SettingCredentialAccess: classCredential,
	sp.SettingMemoryWrite:      classMemory,
}

// lockedCall reports whether the lock escalates a call with these effects:
// any effect outside the permitted classes (an empty list included).
func lockedCall(effects []sp.Effect, allowMemory bool) bool {
	if len(effects) == 0 {
		return true
	}
	for _, e := range effects {
		if c, ok := lockClasses[e.Setting]; !ok || (c != classRead && !(allowMemory && c == classMemory)) {
			return true
		}
	}
	return false
}

func (call TaintCall) unattendedProbe() bool {
	return call.Unattended && slices.ContainsFunc(call.Taint, func(source approval.TaintSource) bool {
		return source.Label == probeTaintSource
	})
}

// postTaintLock is the default TaintLock. It holds no state: the session's
// taint record (append-only, never cleared) is the only input, so nothing
// a tool or the model does can lift it.
type postTaintLock struct{}

func (postTaintLock) Gate(_ context.Context, call TaintCall, decision sp.Decision) (sp.Decision, string) {
	// Probe drift sessions only diagnose. Other tainted sessions may still
	// make memory writes, which the memory layer handles as untrusted.
	if len(call.Taint) == 0 || !lockedCall(call.Effects, !call.unattendedProbe()) {
		return decision, ""
	}
	source := call.Taint[0].Label
	if n := len(call.Taint) - 1; n > 0 {
		source += fmt.Sprintf(" and %d more", n)
	}
	read := "this session has read untrusted content (" + source + "); "
	if call.Unattended {
		return sp.DecisionDeny, read + "changes are denied in an unattended run"
	}
	return sp.DecisionAsk, read + "changes now need your approval"
}

// taintNotice is the one notice emitted when the session becomes tainted.
func taintNotice(source string, locked bool) string {
	if !locked {
		return "Session is now tainted by " + source + ": approvals need the target re-typed"
	}
	return "Session is now tainted by " + source + ": changes will ask for approval and need the target re-typed"
}

// taintRecord is the session's taint provenance. It has its own lock so an
// Observer may read it from inside an event callback.
type taintRecord struct {
	mu      sync.Mutex
	sources []approval.TaintSource
}

// add records label and reports whether it is the session's first source.
func (r *taintRecord) add(label string, now time.Time) bool {
	label = termui.SanitizeLine(secrets.Mask(label))
	if label == "" {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.sources {
		if s.Label == label {
			return false
		}
	}
	switch {
	case len(r.sources) < maxTaintSources-1:
		r.sources = append(r.sources, approval.TaintSource{Label: label, At: now})
	case len(r.sources) == maxTaintSources-1:
		r.sources = append(r.sources, approval.TaintSource{Label: "(further untrusted sources)", At: now})
	}
	return len(r.sources) == 1
}

func (r *taintRecord) snapshot() []approval.TaintSource {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.sources) == 0 {
		return nil
	}
	return append([]approval.TaintSource(nil), r.sources...)
}

// stricter returns the stricter of two decisions; an unknown decision
// counts as deny.
func stricter(a, b sp.Decision) sp.Decision {
	rank := func(d sp.Decision) int {
		switch d {
		case sp.DecisionAllow:
			return 0
		case sp.DecisionAsk:
			return 1
		default:
			return 2
		}
	}
	if rank(b) > rank(a) {
		if !b.Valid() {
			return sp.DecisionDeny
		}
		return b
	}
	if !a.Valid() {
		return sp.DecisionDeny
	}
	return a
}
