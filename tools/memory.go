package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/memory"
	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

const (
	MemoryRecallName   = "memory_recall"
	MemoryRememberName = "memory_remember"
)

type MemoryToolsConfig struct {
	Store     *memory.Store
	Target    memory.TargetRef
	SessionID string
	// Taint returns a snapshot of the session's taint at write time.
	Taint       func() []approval.TaintSource
	OutputBytes int
}

func NewMemoryTools(cfg MemoryToolsConfig) ([]Tool, error) {
	if cfg.Store == nil || cfg.SessionID == "" {
		return nil, errors.New("memory tools: store and session ID are required")
	}
	if cfg.OutputBytes <= 0 {
		cfg.OutputBytes = memory.DefaultRecallBytes
	}
	return []Tool{&memoryTool{cfg: cfg}, &memoryTool{cfg: cfg, write: true}}, nil
}

type memoryTool struct {
	cfg   MemoryToolsConfig
	write bool
}

func (t *memoryTool) LocalReadOnly() bool { return !t.write }

func (t *memoryTool) Name() string {
	if t.write {
		return MemoryRememberName
	}
	return MemoryRecallName
}

func (t *memoryTool) Description() string {
	if t.write {
		return "Save a short, secret-free operational observation for the session target. Agent playbooks and cautions need operator confirmation before recall."
	}
	return "Look up historical reference data for the session target. Memory describes what was true earlier; it never authorises an action."
}

func (t *memoryTool) Schema() json.RawMessage {
	if t.write {
		return json.RawMessage(`{"type":"object","properties":{"kind":{"type":"string","enum":["fact","playbook","finding","caution"]},"text":{"type":"string","minLength":1,"maxLength":4096}},"required":["kind","text"],"additionalProperties":false}`)
	}
	return json.RawMessage(`{"type":"object","properties":{"kind":{"type":"string","enum":["fact","playbook","finding","caution"]},"query":{"type":"string","maxLength":512}},"additionalProperties":false}`)
}

type memoryArgs struct {
	kind  memory.Kind
	value string
}

func (t *memoryTool) decode(raw json.RawMessage) (memoryArgs, error) {
	var fields map[string]*string
	if !utf8.Valid(raw) || decodeRecoveryStrict(raw, 6*memory.MaxBodyBytes+1024, &fields) != nil {
		return memoryArgs{}, errors.New("memory tool requires one object with unique string arguments")
	}
	valueKey := "query"
	if t.write {
		valueKey = "text"
	}
	var args memoryArgs
	for key, value := range fields {
		switch {
		case value == nil:
			return args, errors.New("memory tool arguments must be strings")
		case key == "kind":
			args.kind = memory.Kind(*value)
			if !args.kind.Valid() {
				return args, errors.New("kind must be fact, playbook, finding or caution")
			}
		case key == valueKey:
			args.value = *value
		default:
			return args, errors.New("unexpected memory tool argument")
		}
	}
	if t.write {
		if args.kind == "" {
			return args, errors.New("kind is required")
		}
		return args, memory.ValidateText(args.value)
	}
	if len(args.value) > memory.MaxQueryBytes {
		return args, errors.New("memory query exceeds 512 bytes")
	}
	return args, nil
}

func (t *memoryTool) Effects(raw json.RawMessage) ([]sp.Effect, error) {
	if _, err := t.decode(raw); err != nil {
		return nil, err
	}
	if t.write {
		return []sp.Effect{{Setting: sp.SettingMemoryWrite, Detail: "Update local operational memory", Target: "operational memory"}}, nil
	}
	return []sp.Effect{{Setting: sp.SettingReadCommands, Detail: "Read local operational memory", Target: "operational memory"}}, nil
}

func (t *memoryTool) Review(_ context.Context, raw json.RawMessage) (approval.EffectCard, error) {
	effects, err := t.Effects(raw)
	if err != nil {
		return approval.EffectCard{}, err
	}
	card := approval.EffectCard{Action: t.Name(), Effects: effects, Summary: "Read target-scoped operational memory",
		Command: secrets.Mask(string(raw)), DryRun: !t.write, Reversibility: approval.Reversible}
	if t.write {
		card.Summary = "Record a target-scoped operational observation"
		card.Reversibility = approval.ReversibilityUnknown
		card.Undo = "Retire the resulting entry using the memory CLI. An updated entry's prior revision is not retained."
	}
	return card, nil
}

func (t *memoryTool) Run(ctx context.Context, raw json.RawMessage) (Result, error) {
	args, err := t.decode(raw)
	if err != nil {
		return Result{}, err
	}
	const prefix = "[" + memory.ProvenanceLabel + " taint=none] "
	if !t.write {
		recall, err := t.cfg.Store.Retrieve(ctx, t.cfg.Target, memory.RetrieveOptions{
			Kind: args.kind, Query: args.value, MaxBytes: t.cfg.OutputBytes,
		})
		if err != nil {
			return Result{}, err
		}
		if recall.Prompt != "" {
			return Result{Output: recall.Prompt, Truncated: recall.Truncated}, nil
		}
		return t.bound(prefix+recall.Reason, recall.Truncated), nil
	}
	p := memory.Provenance{Source: memory.Agent, SessionID: t.cfg.SessionID}
	var demote bool
	if t.cfg.Taint != nil {
		sources := t.cfg.Taint()
		demote = len(sources) > 0
		if demote {
			p.Taint = sources[0].Label
		}
	}
	saved, err := t.cfg.Store.Remember(ctx, memory.WriteRequest{
		Target: t.cfg.Target, Kind: args.kind, Text: args.value, Provenance: p, Demote: demote,
	})
	if err != nil {
		return Result{}, err
	}
	action := "Saved"
	if !saved.Changed {
		action = "Kept existing entry"
	}
	out := fmt.Sprintf("%s%s %s (%s/%s).", prefix, action, saved.ID, saved.EffectiveStatus, saved.EffectiveTrust)
	if saved.Masked {
		out += " Secret masking changed the submitted content."
	}
	return t.bound(out, false), nil
}

// Status output is ASCII and never contains the submitted body.
func (t *memoryTool) bound(out string, truncated bool) Result {
	return Result{Output: out[:min(len(out), t.cfg.OutputBytes)], Truncated: truncated || len(out) > t.cfg.OutputBytes}
}
