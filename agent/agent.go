package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"sync"
	"time"

	"github.com/glebenator/cvkeharness/approval"
	"github.com/glebenator/cvkeharness/authority"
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
	DefaultGrantTTL        = 2 * time.Minute
	// approvalWindow is how long an approval request stays answerable.
	approvalWindow = authority.MaxGrantTTL
)

// ErrStepLimit is returned when a turn used Options.MaxSteps model calls
// or Options.MaxToolCalls tool calls without finishing.
var ErrStepLimit = errors.New("agent: step limit reached")

// ErrContextBudget is returned when the conversation cannot be trimmed to
// Options.MaxContextBytes.
var ErrContextBudget = errors.New("agent: conversation exceeds the context budget")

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
	// Observer receives the event stream; nil discards it.
	Observer Observer
	// TaintLock is the S3-06 post-taint seam; nil means none.
	TaintLock TaintLock

	// Host labels the target host in the system prompt and on generic
	// approval cards. Default "localhost".
	Host string
	// WorkDir is the working directory tools resolve relative paths from
	// (it is bound into every grant). Default os.Getwd.
	WorkDir string
	// Principal is the identity grants are bound to. Default: OS user.
	Principal string
	// SystemPrompt overrides the generated system prompt.
	SystemPrompt string
	// Unattended tells the TaintLock no operator is present.
	Unattended bool

	// MaxSteps bounds model calls per turn; MaxToolCalls bounds tool calls
	// per turn.
	MaxSteps, MaxToolCalls int
	// MaxOutputBytes caps each tool result handed to the model (after the
	// tool's own cap). Pass the policy's limits.output_bytes.
	MaxOutputBytes int
	// MaxContextBytes bounds the request size; see trimContext for the rule.
	MaxContextBytes int
	// MaxTokens caps each completion (0: provider default).
	MaxTokens int
	// ToolTimeout bounds each tool run; ModelTimeout each model call;
	// AdvisorTimeout each advisor call.
	ToolTimeout, ModelTimeout, AdvisorTimeout time.Duration
	// GrantTTL is the lifetime of grants minted after an approval; they are
	// consumed immediately. At most authority.MaxGrantTTL.
	GrantTTL time.Duration

	// PromptDumpPath, when set, appends one masked JSON line per model call
	// (request, response or error) to that file (created 0600).
	PromptDumpPath string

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
		f, err := openDump(opts.PromptDumpPath)
		if err != nil {
			return nil, err
		}
		a.dump = f
	}
	return a, nil
}

func openDump(path string) (*os.File, error) {
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return nil, fmt.Errorf("agent: prompt dump %s is not a regular file", path)
	}
	f, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("agent: open prompt dump: %w", err)
	}
	return f, nil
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
// ErrContextBudget) or ctx ends. Cancelling ctx stops the provider stream
// and kills running tools. The conversation keeps whatever completed, so a
// later Run continues it.
func (a *Agent) Run(ctx context.Context, userText string) (TurnResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var res TurnResult
	a.messages = append(a.messages, provider.Message{Role: provider.RoleUser, Content: secrets.Mask(userText)})
	userIdx := len(a.messages) - 1
	for {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		if res.Steps >= a.opts.MaxSteps {
			return res, fmt.Errorf("%w: %d model calls this turn", ErrStepLimit, res.Steps)
		}
		trimmed, ok := trimContext(a.messages, userIdx, a.opts.MaxContextBytes)
		if !ok {
			return res, ErrContextBudget
		}
		if trimmed.dropped > 0 || trimmed.elided > 0 {
			a.messages, userIdx = trimmed.messages, trimmed.userIdx
			a.emit(Event{Kind: EventNotice, Text: fmt.Sprintf("context trimmed: %d tool results elided, %d older messages dropped", trimmed.elided, trimmed.dropped)})
		}
		resp, err := a.chat(ctx)
		res.Steps++
		if err != nil {
			return res, err
		}
		res.Usage.InputTokens += resp.Usage.InputTokens
		res.Usage.OutputTokens += resp.Usage.OutputTokens
		res.Usage.CachedInputTokens += resp.Usage.CachedInputTokens
		res.FinishReason = resp.FinishReason
		usage := resp.Usage
		a.emit(Event{Kind: EventUsage, Usage: &usage})

		msg := resp.Message
		msg.Role = provider.RoleAssistant
		msg.Content = secrets.Mask(msg.Content)
		a.messages = append(a.messages, msg)
		if len(msg.ToolCalls) == 0 {
			res.Text = msg.Content
			return res, nil
		}
		for i, call := range msg.ToolCalls {
			if res.ToolCalls >= a.opts.MaxToolCalls {
				// Every requested call needs an answer for the next request
				// to be well formed.
				for _, rest := range msg.ToolCalls[i:] {
					a.answer(rest, wrapResult(rest.Name, ToolRejected, "", false, "not run: the per-turn tool call limit was reached"))
				}
				return res, fmt.Errorf("%w: %d tool calls this turn", ErrStepLimit, res.ToolCalls)
			}
			res.ToolCalls++
			content := a.dispatch(ctx, call)
			a.answer(call, content)
			if err := ctx.Err(); err != nil {
				for _, rest := range msg.ToolCalls[i+1:] {
					a.answer(rest, wrapResult(rest.Name, ToolCancelled, "", false, "not run: the turn was cancelled"))
				}
				return res, err
			}
		}
	}
}

func (a *Agent) answer(call provider.ToolCall, content string) {
	a.messages = append(a.messages, provider.Message{Role: provider.RoleTool, ToolCallID: call.ID, Content: content})
}

// chat runs one model call with streaming text events and the prompt dump.
func (a *Agent) chat(ctx context.Context) (provider.Response, error) {
	ctx, cancel := context.WithTimeout(ctx, a.opts.ModelTimeout)
	defer cancel()
	req := provider.Request{
		Model: a.opts.Model.ID, Messages: append([]provider.Message(nil), a.messages...),
		Tools: a.specs, MaxTokens: a.opts.MaxTokens,
	}
	stream := &textStream{emit: func(s string) { a.emit(Event{Kind: EventText, Text: s}) }}
	resp, err := a.opts.Model.Provider.Chat(ctx, req, func(e provider.Event) {
		if e.Kind == provider.EventText {
			stream.write(e.Text)
		}
	})
	stream.flush()
	a.dumpRecord(req, resp, err)
	if err != nil {
		return resp, fmt.Errorf("model %s: %w", a.opts.Model.ID, err)
	}
	return resp, nil
}

// dumpRecord appends one complete, masked record per model call.
func (a *Agent) dumpRecord(req provider.Request, resp provider.Response, callErr error) {
	a.dumpMu.Lock()
	defer a.dumpMu.Unlock()
	if a.dump == nil {
		return
	}
	rec := struct {
		Time     time.Time          `json:"time"`
		Provider string             `json:"provider"`
		Request  provider.Request   `json:"request"`
		Response *provider.Response `json:"response,omitempty"`
		Error    string             `json:"error,omitempty"`
	}{Time: a.opts.Now().UTC(), Provider: a.opts.Model.Provider.Name(), Request: req}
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
