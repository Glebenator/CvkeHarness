// Runs model turns, tracks tool replies, and records model traffic when prompt dumps are enabled.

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

const (
	DefaultMaxSteps          = 24
	DefaultMaxToolCalls      = 48
	DefaultMaxOutputBytes    = 32 << 10
	DefaultMaxContextBytes   = 512 << 10
	DefaultToolTimeout       = 5 * time.Minute
	DefaultModelTimeout      = 5 * time.Minute
	DefaultGrantTTL          = 10 * time.Second
	DefaultBudgetedMaxTokens = 8192
	approvalWindow           = authority.MaxGrantTTL
)

var ErrStepLimit = errors.New("reached the model-step limit")

var ErrToolCallLimit = errors.New("reached the tool-call limit")

var ErrContextBudget = errors.New("agent: conversation exceeds the context budget")

var ErrIncompleteAnswer = errors.New("incomplete answer")

var ErrApprovalDeferred = errors.New("scheduled action is waiting for approval")

var ErrProbeActionDenied = errors.New("unattended probe action denied by the taint lock")

var ErrTokenBudget = errors.New("scheduled turn reached its model token budget")

type Options struct {
	Model          provider.Model
	Advisor        provider.Model
	Reviewer       provider.Model
	Registry       *tools.Registry
	Authority      authority.Authority
	Broker         approval.Broker
	ResumeApproval func(context.Context, approval.Request) (string, error)
	Observer       Observer
	TaintLock      TaintLock
	NoTaintLock    bool

	Host           string
	Environment    string
	TargetVerified bool
	WorkDir        string
	Principal      string
	SystemPrompt   string
	Reference      func(context.Context) (string, error)
	Unattended     bool
	NoOperator     bool

	MaxSteps, MaxToolCalls                    int
	MaxOutputBytes                            int
	MaxContextBytes                           int
	MaxTokens                                 int
	TokenBudget                               int
	ToolTimeout, ModelTimeout, AdvisorTimeout time.Duration
	ReviewerTimeout                           time.Duration
	GrantTTL                                  time.Duration

	PromptDumpPath string
	Protected      *protected.Set

	Now func() time.Time
}

type TurnResult struct {
	Text             string
	Steps, ToolCalls int
	Usage            provider.Usage
	UsageUnreported  bool
	FinishReason     string
}

type Agent struct {
	opts       Options
	mu         sync.Mutex
	messages   []provider.Message
	specs      []provider.ToolSpec
	taint      taintRecord
	transcript transcript
	autoState  autoState
	lastReview *Review
	meter      turnMeter
	replay     replayCursor
	dump       *os.File
	dumpMu     sync.Mutex
}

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
	case opts.Authority.Policy().AutoReview() && (opts.Reviewer.Provider == nil || opts.Reviewer.ID == ""):
		return nil, errors.New("agent: the auto profile requires a reviewer model")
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
	defDur(&opts.ReviewerTimeout, defaultReviewerTimeout)
	defDur(&opts.GrantTTL, DefaultGrantTTL)
	opts.GrantTTL = min(opts.GrantTTL, authority.MaxGrantTTL)
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Observer == nil {
		opts.Observer = ObserverFunc(func(Event) {})
	}
	a := &Agent{opts: opts}
	if opts.SystemPrompt == "" {
		opts.SystemPrompt = SystemPrompt(opts.Registry, opts.Host, opts.WorkDir) + a.autoPrompt()
		a.opts.SystemPrompt = opts.SystemPrompt
	}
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

func within(p, dir string) bool {
	if dir == "" {
		return false
	}
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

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

func (a *Agent) Taint() []approval.TaintSource { return a.taint.snapshot() }

func (a *Agent) emit(e Event) { a.opts.Observer.OnEvent(e) }

func (a *Agent) Run(ctx context.Context, userText string) (TurnResult, error) {
	return a.run(ctx, userText, nil)
}

func (a *Agent) RunWithProbeObservation(ctx context.Context, userText, output string, truncated bool) (TurnResult, error) {
	return a.run(ctx, userText, &probeObservation{output, truncated})
}

type probeObservation struct {
	output    string
	truncated bool
}

func (a *Agent) run(ctx context.Context, userText string, probe *probeObservation) (res TurnResult, _ error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	ctx = tools.WithOutcomeAuditWarning(ctx, func(warning string) { a.emit(Event{Kind: EventNotice, Text: warning}) })
	a.transcript.addUser(userText, OriginFrom(ctx))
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
	a.meter = turnMeter{budget: a.opts.TokenBudget, remaining: a.opts.TokenBudget}
	defer func() { res.Usage, res.UsageUnreported = a.meter.usage, a.meter.unreported }()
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
		maxTokens, err := a.meter.allow(a.opts.MaxTokens)
		if err != nil {
			return res, err
		}
		resp, err := a.chat(ctx, maxTokens)
		res.Steps++
		if err != nil {
			return res, err
		}
		a.meter.charge(resp.Usage, maxTokens)
		if a.meter.overspent() || (a.meter.spent() && len(resp.Message.ToolCalls) > 0) {
			return res, ErrTokenBudget
		}
		res.FinishReason = resp.FinishReason
		usage := resp.Usage
		a.emit(Event{Kind: EventUsage, Usage: &usage})

		msg := resp.Message
		msg.Role = provider.RoleAssistant
		msg.Content = secrets.Mask(msg.Content)
		calls := slices.Clone(msg.ToolCalls)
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
				case errors.Is(stop, ErrApprovalDeferred), errors.Is(stop, ErrProbeActionDenied), errors.Is(stop, ErrTokenBudget):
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

type turnMeter struct {
	usage             provider.Usage
	budget, remaining int
	unreported        bool
}

func (m *turnMeter) allow(maxTokens int) (int, error) {
	if m.budget <= 0 {
		return maxTokens, nil
	}
	if m.spent() {
		return 0, ErrTokenBudget
	}
	if maxTokens == 0 {
		maxTokens = DefaultBudgetedMaxTokens
	}
	return min(maxTokens, m.remaining), nil
}

func (m *turnMeter) charge(u provider.Usage, maxTokens int) {
	m.usage.InputTokens += u.InputTokens
	m.usage.OutputTokens += u.OutputTokens
	m.usage.CachedInputTokens += u.CachedInputTokens
	if m.budget <= 0 {
		return
	}
	charged := max(0, u.InputTokens) + max(0, u.OutputTokens)
	if charged == 0 {
		m.unreported = true
		charged = maxTokens
	}
	m.remaining -= charged
}

func (m *turnMeter) spent() bool { return m.budget > 0 && m.remaining <= 0 }

func (m *turnMeter) overspent() bool { return m.budget > 0 && m.remaining < 0 }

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
