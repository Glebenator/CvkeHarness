package agent

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"

	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/internal/termui"
	"github.com/glebenator/cvkeharness/tools"
)

// The scheduler's broker journals an approved execution before the first
// possible side effect and stores only the bounded, masked model response.
type approvedActionJournal interface {
	ReplayApprovedAction(context.Context, string) ([]byte, error)
	BeginApprovedAction(context.Context, string, string) error
	FinishApprovedAction(context.Context, string, []byte) error
}

type approvedActionResult struct {
	Content string
	Taint   string
	Event   ToolEvent
}

// replayCursor numbers identical calls within a turn, so the n-th repeat of
// a call maps to the n-th journaled execution: mkdir A; rmdir A; mkdir A
// replays the first mkdir once and asks again for the second.
type replayCursor struct {
	seen    map[string]int
	current string
}

// This key identifies a previously answered request: the call and its
// occurrence index in this turn. It never authorizes execution. New
// execution still requires a grant for the current plan. dispatch derives it
// once per call; runApprovedAction journals under the same key.
func (a *Agent) nextApprovedActionKey(ctx context.Context, tool string, args json.RawMessage) (string, error) {
	a.replay.current = ""
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return "", err
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	call := tool + "\x00" + string(canonical)
	if a.replay.seen == nil {
		a.replay.seen = map[string]int{}
	}
	n := a.replay.seen[call]
	a.replay.seen[call] = n + 1
	mac, err := a.opts.Authority.RecordMAC(ctx, "scheduler.action.key/v2",
		[][]byte{[]byte(a.opts.Host), []byte(a.opts.Principal), []byte(a.opts.WorkDir), []byte(tool), canonical, []byte(strconv.Itoa(n))})
	if err != nil {
		return "", err
	}
	a.replay.current = hex.EncodeToString(mac)
	return a.replay.current, nil
}

func (a *Agent) replayApprovedAction(ctx context.Context, journal approvedActionJournal, key string, ev *ToolEvent) (string, bool, error) {
	raw, err := journal.ReplayApprovedAction(ctx, key)
	if err != nil || raw == nil {
		return "", false, err
	}
	var saved approvedActionResult
	if err := json.Unmarshal(raw, &saved); err != nil {
		return "", false, err
	}
	replay := saved.Event
	replay.CallID, replay.Name, replay.Summary = ev.CallID, ev.Name, ev.Summary
	a.emitTool(EventToolStarted, &replay)
	a.recordTaint(saved.Taint)
	a.emitTool(EventToolFinished, &replay)
	return saved.Content, true, nil
}

func (a *Agent) runApprovedAction(ctx context.Context, tool tools.Tool, args json.RawMessage, ev *ToolEvent, grantID string) (string, error) {
	journal, ok := a.opts.Broker.(approvedActionJournal)
	if !ok {
		return a.runTool(ctx, tool, args, ev)
	}
	key := a.replay.current
	err := errors.New("approved action has no replay key")
	if key != "" {
		err = journal.BeginApprovedAction(ctx, key, grantID)
	}
	if err != nil {
		return a.finish(ev, ToolError, "could not journal the approved action"), err
	}
	res, toolErr := a.execute(ctx, tool, args)
	content, stop := a.finishRun(ctx, ev, tool.Name(), res, toolErr)
	if stop != nil {
		return content, stop
	}
	stored := approvedActionResult{Content: content, Event: *ev,
		Taint: termui.SanitizeLine(secrets.Mask(res.Taint))}
	stored.Event.CallID, stored.Event.Summary = "", ""
	raw, err := json.Marshal(stored)
	if err == nil {
		err = journal.FinishApprovedAction(ctx, key, raw)
	}
	return content, err
}
