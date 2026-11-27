// Tracks taint sources and adjusts tool decisions for tainted sessions.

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

const maxTaintSources = 32

const probeTaintSource = "scheduled_probe"

type TaintCall struct {
	Tool       string
	Args       json.RawMessage
	Effects    []sp.Effect
	Taint      []approval.TaintSource
	Unattended bool
}

type TaintLock interface {
	Gate(ctx context.Context, call TaintCall, decision sp.Decision) (sp.Decision, string)
}

type effectClass int

const (
	classMutating effectClass = iota
	classRead
	classMemory
	classNetwork
	classRemote
	classSchedule
	classPrivilege
	classCredential
)

var lockClasses = map[string]effectClass{
	sp.SettingReadCommands:        classRead,
	sp.SettingUnknownCommands:     classMutating,
	sp.SettingScriptExecution:     classMutating,
	sp.SettingFileCreate:          classMutating,
	sp.SettingFileOverwrite:       classMutating,
	sp.SettingFileAppend:          classMutating,
	sp.SettingFileDelete:          classMutating,
	sp.SettingPrivilegeEscalation: classPrivilege,
	sp.SettingServiceChanges:      classMutating,
	sp.SettingPackageChanges:      classMutating,
	sp.SettingRawDeviceAccess:     classMutating,
	sp.SettingNetworkAccess:       classNetwork,
	sp.SettingRemoteRead:          classRemote,
	sp.SettingRemoteMutation:      classRemote,
	sp.SettingCloudChanges:        classRemote,
	sp.SettingContainerChanges:    classMutating,
	sp.SettingDatabaseDestructive: classMutating,
	sp.SettingScheduledChanges:    classSchedule,
	sp.SettingCredentialAccess:    classCredential,
	sp.SettingMemoryWrite:         classMemory,
}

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

type postTaintLock struct{}

func (postTaintLock) Gate(_ context.Context, call TaintCall, decision sp.Decision) (sp.Decision, string) {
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

func taintNotice(source string, locked bool) string {
	if !locked {
		return "Session is now tainted by " + source + ": approvals need the target re-typed"
	}
	return "Session is now tainted by " + source + ": changes will ask for approval and need the target re-typed"
}

type taintRecord struct {
	mu      sync.Mutex
	sources []approval.TaintSource
}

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
