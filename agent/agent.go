package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
	"github.com/glebenator/cvkeharness/internal/protected"
	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/provider"
	"github.com/glebenator/cvkeharness/tools"
)

// Defaults for the zero fields of Options.
const (
	DefaultMaxSteps        = 24
	DefaultMaxToolCalls    = 48
	DefaultMaxOutputBytes  = 32 << 10
	DefaultMaxContextBytes = 512 << 10
	DefaultToolTimeout     = 5 * time.Minute
	DefaultModelTimeout    = 5 * time.Minute
	// DefaultGrantTTL is short because a grant is minted only after the
	// operator decided and is consumed immediately; the thinking time is
	// before minting.
	DefaultGrantTTL = 10 * time.Second
	// DefaultBudgetedMaxTokens caps each completion of a metered turn when
	// MaxTokens is unset; the remaining budget lowers it further.
	DefaultBudgetedMaxTokens = 8192
	// approvalWindow is how long an approval request stays answerable.
	approvalWindow = authority.MaxGrantTTL
)

// ErrStepLimit is returned when a turn used Options.MaxSteps primary model
// requests without finishing.
var ErrStepLimit = errors.New("reached the model-step limit")

// ErrToolCallLimit is returned when a turn requested more than
// Options.MaxToolCalls tool calls.
var ErrToolCallLimit = errors.New("reached the tool-call limit")

// ErrContextBudget is returned when the conversation cannot be trimmed to
// Options.MaxContextBytes.
var ErrContextBudget = errors.New("agent: conversation exceeds the context budget")

// ErrIncompleteAnswer is returned when the model's final answer stopped for
// a reason other than finishing ("length", "content_filter", ...). The
// partial text is in TurnResult.Text.
var ErrIncompleteAnswer = errors.New("incomplete answer")

// ErrApprovalDeferred ends a scheduled turn when its broker queued an action.
var ErrApprovalDeferred = errors.New("scheduled action is waiting for approval")

// ErrProbeActionDenied ends an unattended probe turn when the taint lock
// denies an action.
var ErrProbeActionDenied = errors.New("unattended probe action denied by the taint lock")

// ErrTokenBudget indicates that the scheduled turn spent its model allowance.
var ErrTokenBudget = errors.New("scheduled turn reached its model token budget")

// Options configures an Agent. Registry, Authority, Broker and Model are
// required.
type Options struct {
	// Model is the Primary binding that runs the loop.
	Model provider.Model
	// Advisor is the Fast binding. When it is set and the policy profile is
	// llm_advisor, the loop asks it for a short note on every approval
	// request (approval.Request.Advice). The note never changes anything.
	Advisor provider.Model
	// Registry is the catalog of tools offered to the model.
	Registry  *tools.Registry
	Authority authority.Authority
	Broker    approval.Broker
	// ResumeApproval opts into durable scheduled approvals. It returns
	// the grant ID for an authenticated, already-minted approval for req,
	// or an empty ID if none matches.
	// A deferred decision then stops the turn at the blocked action.
	ResumeApproval func(context.Context, approval.Request) (string, error)
	// Observer receives the event stream; nil discards it.
	Observer Observer
	// TaintLock replaces the default post-taint lock (see the package doc).
	TaintLock TaintLock
	// NoTaintLock runs without any post-taint lock (tests of the bare
	// loop only); TaintLock must then be nil.
	NoTaintLock bool

	// Host is the session's host label, used in the system prompt, on
	// generic approval cards and in generic grant scopes. The caller should
	// use the same label everywhere it names the host (status header,
	// typed tools). Default "localhost".
	Host string
	// Environment is the operator-configured target environment.
	Environment string
	// TargetVerified reports that the configured target is enrolled and its
	// record authenticates; it applies to the session host only, never to a
	// remote host a card names.
	TargetVerified bool
	// WorkDir is the working directory tools resolve relative paths from
	// (it is bound into every grant). Default os.Getwd.
	WorkDir string
	// Principal is the identity grants are bound to. Default: OS user.
	Principal string
	// SystemPrompt overrides the generated system prompt.
	SystemPrompt string
	// Reference retrieves a bounded historical reference block for the current turn.
	Reference func(context.Context) (string, error)
	// Unattended tells the TaintLock no operator is present.
	Unattended bool

	// MaxSteps bounds primary model requests per turn (advisor calls and
	// HTTP retries are not counted); MaxToolCalls bounds tool calls per
	// turn.
	MaxSteps, MaxToolCalls int
	// MaxOutputBytes caps each tool result handed to the model (after the
	// tool's own cap). Pass the policy's limits.output_bytes.
	MaxOutputBytes int
	// MaxContextBytes bounds the request size; see trimContext for the rule.
	MaxContextBytes int
	// MaxTokens caps each completion (0: provider default).
	MaxTokens int
	// TokenBudget meters all primary requests in a turn: each completion is
	// capped at min(MaxTokens, remaining budget). For providers that omit
	// usage, each request draws down that whole completion cap.
	TokenBudget int
	// ToolTimeout bounds each tool run; ModelTimeout each model call;
	// AdvisorTimeout each advisor call.
	ToolTimeout, ModelTimeout, AdvisorTimeout time.Duration
	// GrantTTL is the lifetime of grants minted after an approval; they are
	// consumed immediately. At most authority.MaxGrantTTL.
	GrantTTL time.Duration

	// PromptDumpPath, when set, appends one masked JSON line per model call,
	// primary and advisor (request, response or error), to that file. The
	// file is opened without following symlinks and must be a regular file
	// owned by the user with mode 0600 (it is created so); it may not be
	// inside WorkDir or a protected location.
	PromptDumpPath string
	// Protected is the deny list the prompt dump path is checked against.
	// Default protected.Host().
	Protected *protected.Set

	// Now is the clock; default time.Now.
	Now func() time.Time
}

// TurnResult summarizes one completed turn.
type TurnResult struct {
	// Text is the final assistant text, masked (not terminal-sanitized).
	Text string
	// Steps is the number of model calls; ToolCalls the tool calls made.
	Steps, ToolCalls int
	Usage            provider.Usage
	UsageUnreported  bool
	// FinishReason is the last response's normalized stop reason.
	FinishReason string
}

// Agent is one conversation with the Primary model. It is not safe for
// concurrent turns: Run serializes them.
type Agent struct {
	opts     Options
	mu       sync.Mutex
	messages []provider.Message
	specs    []provider.ToolSpec
	taint    taintRecord
	replay   replayCursor
	dump     *os.File
	dumpMu   sync.Mutex
}

// New validates opts, applies defaults and returns an Agent.
func New(opts Options) (*Agent, error) {
	switch {
	case opts.Model.Provider == nil || opts.Model.ID == "":
		return nil, errors.New("agent: a Primary model is required")
	case opts.Registry == nil:
		return nil, errors.New("agent: a tool registry is required")
	case opts.Authority == nil:
		return nil, errors.New("agent: an Authority is required")
	case opts.Broker == nil:
		return nil, errors.New("agent: an approval broker is required")
	}
	switch {
	case opts.NoTaintLock && opts.TaintLock != nil:
		return nil, errors.New("agent: NoTaintLock and TaintLock are mutually exclusive")
	case !opts.NoTaintLock && opts.TaintLock == nil:
		opts.TaintLock = postTaintLock{}
	}
	if opts.Host == "" {
		opts.Host = "localhost"
	}
	if opts.WorkDir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return nil, fmt.Errorf("agent: working directory: %w", err)
		}
		opts.WorkDir = wd
	}
	if opts.Principal == "" {
		u, err := user.Current()
		if err != nil || u.Username == "" {
			return nil, fmt.Errorf("agent: no principal configured and the OS user is unknown: %v", err)
		}
		opts.Principal = u.Username
	}
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&opts.MaxSteps, DefaultMaxSteps)
	def(&opts.MaxToolCalls, DefaultMaxToolCalls)
	def(&opts.MaxOutputBytes, DefaultMaxOutputBytes)
	def(&opts.MaxContextBytes, DefaultMaxContextBytes)
	defDur := func(v *time.Duration, d time.Duration) {
		if *v <= 0 {
			*v = d
		}
	}
	defDur(&opts.ToolTimeout, DefaultToolTimeout)
	defDur(&opts.ModelTimeout, DefaultModelTimeout)
	defDur(&opts.AdvisorTimeout, defaultAdvisorTimeout)
	defDur(&opts.GrantTTL, DefaultGrantTTL)
	opts.GrantTTL = min(opts.GrantTTL, authority.MaxGrantTTL)
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Observer == nil {
		opts.Observer = ObserverFunc(func(Event) {})
	}
	if opts.SystemPrompt == "" {
		opts.SystemPrompt = SystemPrompt(opts.Registry, opts.Host, opts.WorkDir)
	}
	a := &Agent{opts: opts}
	for _, t := range opts.Registry.Tools() {
		a.specs = append(a.specs, provider.ToolSpec{Name: t.Name(), Description: t.Description(), Parameters: t.Schema()})
	}
	a.messages = []provider.Message{{Role: provider.RoleSystem, Content: opts.SystemPrompt}}
	if opts.PromptDumpPath != "" {
		set := opts.Protected
		if set == nil {
			host := protected.Host()
			set = &host
		}
		f, err := openDump(opts.PromptDumpPath, opts.WorkDir, *set)
		if err != nil {
			return nil, err
		}
		a.dump = f
	}
	return a, nil
}

// openDump opens the prompt dump for appending. The dump holds whole
// conversations, so it must stay private and out of the tools' reach.
func openDump(path, workDir string, set protected.Set) (*os.File, error) {
	if set.Home() == "" {
		return nil, errors.New("agent: prompt dump requires a protected home directory")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("agent: prompt dump: %w", err)
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err != nil {
		return nil, fmt.Errorf("agent: prompt dump directory: %w", err)
	}
	full := filepath.Join(dir, filepath.Base(abs))
	if wd, err := filepath.EvalSymlinks(workDir); err == nil {
		workDir = wd
	}
	for _, p := range []string{abs, full} {
		if within(p, workDir) {
			return nil, fmt.Errorf("agent: prompt dump %s is inside the working directory %s, where tools could read it back; choose a path outside it", abs, workDir)
		}
		if reason, denied := set.Denied(p); denied {
			return nil, fmt.Errorf("agent: prompt dump %s is in a protected location (%s); choose another path", abs, reason)
		}
	}
	f, err := openPrivateAppend(full)
	if err != nil {
		return nil, fmt.Errorf("agent: prompt dump: %w", err)
	}
	return f, nil
}

// within reports whether p is dir or lies beneath it.
func within(p, dir string) bool {
	if dir == "" {
		return false
	}
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// Close releases the prompt dump file.
func (a *Agent) Close() error {
	a.dumpMu.Lock()
	defer a.dumpMu.Unlock()
	if a.dump == nil {
		return nil
	}
	err := a.dump.Close()
	a.dump = nil
	return err
}

// Taint returns the session's taint record (oldest first). It is safe to
// call at any time, including from an Observer callback.
func (a *Agent) Taint() []approval.TaintSource { return a.taint.snapshot() }

func (a *Agent) emit(e Event) { a.opts.Observer.OnEvent(e) }

// Run adds userText to the conversation and runs the loop until the model
// answers without tool calls, a bound is hit (ErrStepLimit,
// ErrToolCallLimit, ErrContextBudget), the answer is cut off
// (ErrIncompleteAnswer), a tool crashes (ErrToolCrashed) or ctx ends.
// Cancelling ctx stops the provider stream and kills running tools. The
// conversation keeps whatever completed, so a later Run continues it.
func (a *Agent) Run(ctx context.Context, userText string) (TurnResult, error) {
	return a.run(ctx, userText, nil)
}

// RunWithProbeObservation starts the turn tainted and frames probe output
// with the same bounds and untrusted-data markers as a tool result.
func (a *Agent) RunWithProbeObservation(ctx context.Context, userText, output string, truncated bool) (TurnResult, error) {
	return a.run(ctx, userText, &probeObservation{output, truncated})
}

type probeObservation struct {
	output    string
	truncated bool
}

func (a *Agent) run(ctx context.Context, userText string, probe *probeObservation) (TurnResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	ctx = tools.WithOutcomeAuditWarning(ctx, func(warning string) { a.emit(Event{Kind: EventNotice, Text: warning}) })
	var res TurnResult
	content := secrets.Mask(userText)
	if probe != nil {
		a.taint.add(probeTaintSource, a.opts.Now())
		body, cut := boundOutput(probe.output, a.opts.MaxOutputBytes)
		content += "\n\n" + wrapResult(probeTaintSource, ToolFailed, probeTaintSource, cut || probe.truncated, body)
	}
	a.refreshReference(ctx)
	a.messages = append(a.messages, provider.Message{Role: provider.RoleUser, Content: content})
	userIdx := len(a.messages) - 1
	a.replay = replayCursor{}
	remaining := a.opts.TokenBudget
	for {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		if res.Steps >= a.opts.MaxSteps {
			return res, fmt.Errorf("%w after %d requests", ErrStepLimit, res.Steps)
		}
		trimmed, ok := trimContext(a.messages, userIdx, a.opts.MaxContextBytes)
		if !ok {
			return res, ErrContextBudget
		}
		if trimmed.dropped > 0 || trimmed.elided > 0 {
			a.messages, userIdx = trimmed.messages, trimmed.userIdx
			a.emit(Event{Kind: EventNotice, Text: fmt.Sprintf("context trimmed: %d tool results elided, %d older messages dropped", trimmed.elided, trimmed.dropped)})
		}
		maxTokens := a.opts.MaxTokens
		if a.opts.TokenBudget > 0 {
			if remaining <= 0 {
				return res, ErrTokenBudget
			}
			if maxTokens == 0 {
				maxTokens = DefaultBudgetedMaxTokens
			}
			maxTokens = min(maxTokens, remaining)
		}
		resp, err := a.chat(ctx, maxTokens)
		res.Steps++
		if err != nil {
			return res, err
		}
		res.Usage.InputTokens += resp.Usage.InputTokens
		res.Usage.OutputTokens += resp.Usage.OutputTokens
		res.Usage.CachedInputTokens += resp.Usage.CachedInputTokens
		if a.opts.TokenBudget > 0 {
			charged := max(0, resp.Usage.InputTokens) + max(0, resp.Usage.OutputTokens)
			if charged == 0 {
				res.UsageUnreported = true
				charged = maxTokens
			}
			remaining -= charged
			if remaining < 0 || (remaining == 0 && len(resp.Message.ToolCalls) > 0) {
				return res, ErrTokenBudget
			}
		}
		res.FinishReason = resp.FinishReason
		usage := resp.Usage
		a.emit(Event{Kind: EventUsage, Usage: &usage})

		msg := resp.Message
		msg.Role = provider.RoleAssistant
		msg.Content = secrets.Mask(msg.Content)
		calls := slices.Clone(msg.ToolCalls)
		// Rejected arguments stay out of history: the call ID is kept so
		// its answer still matches, the payload becomes a short note.
		msg.ToolCalls = slices.Clone(msg.ToolCalls)
		for i, call := range msg.ToolCalls {
			if _, err := normalizeArgs(call.Arguments); err != nil {
				msg.ToolCalls[i].Arguments = rejectedArgs(call.Arguments, err)
			}
		}
		a.messages = append(a.messages, msg)
		if len(calls) == 0 {
			res.Text = msg.Content
			return res, incomplete(resp.FinishReason)
		}
		for i, call := range calls {
			if res.ToolCalls >= a.opts.MaxToolCalls {
				// Every requested call needs an answer for the next request
				// to be well formed.
				for _, rest := range calls[i:] {
					a.answer(rest, a.synthetic(rest, ToolSkipped, "the per-turn tool call limit was reached"))
				}
				return res, fmt.Errorf("%w after %d calls", ErrToolCallLimit, res.ToolCalls)
			}
			res.ToolCalls++
			content, stop := a.dispatch(ctx, call)
			a.answer(call, content)
			if stop != nil {
				status, detail := ToolSkipped, "an earlier tool in this turn crashed"
				switch {
				case errors.Is(stop, ErrApprovalDeferred), errors.Is(stop, ErrProbeActionDenied):
					detail = "an earlier tool ended this turn"
				case errors.Is(stop, approval.ErrOperatorCancelled):
					status, detail = ToolCancelled, "the operator cancelled the turn"
					if ctx.Err() != nil {
						stop = ctx.Err()
					}
				}
				for _, rest := range calls[i+1:] {
					a.answer(rest, a.synthetic(rest, status, detail))
				}
				return res, stop
			}
			if err := ctx.Err(); err != nil {
				for _, rest := range calls[i+1:] {
					a.answer(rest, a.synthetic(rest, ToolCancelled, "the turn was cancelled"))
				}
				return res, err
			}
		}
	}
}

// incomplete reports a final answer that did not end normally. An empty
// reason (some local servers omit it) counts as finished.
func incomplete(reason string) error {
	switch reason {
	case "", "stop", "end_turn", "tool_calls":
		return nil
	case "length", "max_tokens":
		return fmt.Errorf("%w: the model's answer was cut off at the output limit", ErrIncompleteAnswer)
	default:
		return fmt.Errorf("%w: the model stopped before finishing (finish reason %q)", ErrIncompleteAnswer, oneLine(reason, 64))
	}
}

func (a *Agent) answer(call provider.ToolCall, content string) {
	a.messages = append(a.messages, provider.Message{Role: provider.RoleTool, ToolCallID: call.ID, Content: content})
}

// chat runs one model call with streaming text events and the prompt dump.
func (a *Agent) chat(ctx context.Context, maxTokens int) (provider.Response, error) {
	ctx, cancel := context.WithTimeout(ctx, a.opts.ModelTimeout)
	defer cancel()
	req := provider.Request{
		Model: a.opts.Model.ID, Messages: append([]provider.Message(nil), a.messages...),
		Tools: a.specs, MaxTokens: maxTokens,
	}
	stream := &textStream{emit: func(s string) { a.emit(Event{Kind: EventText, Text: s}) }}
	resp, err := a.opts.Model.Provider.Chat(ctx, req, func(e provider.Event) {
		if e.Kind == provider.EventText {
			stream.write(e.Text)
		}
	})
	stream.flush()
	a.dumpRecord("primary", a.opts.Model.Provider.Name(), req, resp, err)
	if err != nil {
		return resp, fmt.Errorf("model %s: %w", a.opts.Model.ID, err)
	}
	return resp, nil
}

// dumpRecord appends one complete, masked record per model call; role is
// "primary" or "advisor".
func (a *Agent) dumpRecord(role, providerName string, req provider.Request, resp provider.Response, callErr error) {
	a.dumpMu.Lock()
	defer a.dumpMu.Unlock()
	if a.dump == nil {
		return
	}
	rec := struct {
		Time     time.Time          `json:"time"`
		Role     string             `json:"role"`
		Provider string             `json:"provider"`
		Request  provider.Request   `json:"request"`
		Response *provider.Response `json:"response,omitempty"`
		Error    string             `json:"error,omitempty"`
	}{Time: a.opts.Now().UTC(), Role: role, Provider: providerName, Request: req}
	if callErr != nil {
		rec.Error = callErr.Error()
	} else {
		rec.Response = &resp
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	if err := secrets.WriteMasked(a.dump, append(line, '\n')); err != nil {
		a.emit(Event{Kind: EventNotice, Text: "prompt dump write failed; dump disabled"})
		_ = a.dump.Close()
		a.dump = nil
	}
}
