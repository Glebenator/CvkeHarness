// Records approved action outcomes and replays them when a queued run resumes.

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

type approvedActionJournal interface {
	JournaledAction(context.Context, int) (string, []byte, error)
	BeginApprovedAction(context.Context, int, string, string) error
	FinishApprovedAction(context.Context, string, []byte) error
	ReplayDiverged() error
}

type approvedActionResult struct {
	Content string
	Taint   string
	Event   ToolEvent
}

type replayCursor struct {
	pos     int
	prev    string
	current string
	behind  bool
}

const actionKeyDomain = "scheduler.action.key/v3"

func canonicalArgs(args []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, err
	}
	return json.Marshal(value)
}

func (a *Agent) nextApprovedActionKey(ctx context.Context, tool string, args json.RawMessage) (string, error) {
	a.replay.current, a.replay.behind = "", false
	canonical, err := canonicalArgs(args)
	if err != nil {
		return "", err
	}
	mac, err := a.opts.Authority.RecordMAC(ctx, actionKeyDomain,
		[][]byte{[]byte(a.opts.Host), []byte(a.opts.Principal), []byte(a.opts.WorkDir), []byte(tool), canonical,
			[]byte(strconv.Itoa(a.replay.pos)), []byte(a.replay.prev)})
	if err != nil {
		return "", err
	}
	a.replay.current = hex.EncodeToString(mac)
	return a.replay.current, nil
}

func (a *Agent) replayApprovedAction(ctx context.Context, journal approvedActionJournal, key string, ev *ToolEvent) (string, bool, error) {
	journaled, raw, err := journal.JournaledAction(ctx, a.replay.pos)
	switch {
	case err != nil:
		return "", false, err
	case journaled == "":
		return "", false, nil
	case journaled != key:
		a.replay.behind = true
		return "", false, nil
	case raw == nil:
		return "", false, journal.ReplayDiverged()
	}
	var saved approvedActionResult
	if err := json.Unmarshal(raw, &saved); err != nil {
		return "", false, journal.ReplayDiverged()
	}
	a.advanceReplay(key)
	replay := saved.Event
	replay.CallID, replay.Name, replay.Summary = ev.CallID, ev.Name, ev.Summary
	a.emitTool(EventToolStarted, &replay)
	a.recordTaint(saved.Taint)
	a.emitTool(EventToolFinished, &replay)
	return saved.Content, true, nil
}

func (a *Agent) advanceReplay(key string) {
	a.replay.pos, a.replay.prev, a.replay.current, a.replay.behind = a.replay.pos+1, key, "", false
}

func (a *Agent) replayGate() error {
	if journal, ok := a.opts.Broker.(approvedActionJournal); ok && a.replay.behind {
		return journal.ReplayDiverged()
	}
	return nil
}

func (a *Agent) runApprovedAction(ctx context.Context, tool tools.Tool, args json.RawMessage, ev *ToolEvent, grantID string) (string, error) {
	journal, ok := a.opts.Broker.(approvedActionJournal)
	if !ok {
		return a.runTool(ctx, tool, args, ev)
	}
	key := a.replay.current
	err := errors.New("approved action has no replay key")
	if key != "" && !a.replay.behind {
		err = journal.BeginApprovedAction(ctx, a.replay.pos, key, grantID)
	} else if key != "" {
		err = journal.ReplayDiverged()
	}
	if err != nil {
		return a.finish(ev, ToolError, "could not journal the approved action"), err
	}
	a.advanceReplay(key)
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
