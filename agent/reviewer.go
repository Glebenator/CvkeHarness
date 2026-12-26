// Reads the auto reviewer's verdict and checks it against the approval table and the user's own words.

package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/glebenator/cvkeharness/internal/secrets"
	"github.com/glebenator/cvkeharness/provider"
)

const (
	verdictTool    = "verdict"
	maxReasonBytes = 300
)

type verdict struct{ Risk, Authorization, Quote, Outcome, Reason string }

type reviewOutcome string

const (
	reviewApprove reviewOutcome = "approve"
	reviewBlock   reviewOutcome = "block"
	reviewAskUser reviewOutcome = "ask_user"
)

var verdictFields = map[string][]string{
	"risk":          {"low", "medium", "high", "critical"},
	"authorization": {"explicit", "implied", "none", "forbidden"},
	"outcome":       {string(reviewApprove), string(reviewBlock), string(reviewAskUser)},
	"quote":         nil,
	"reason":        nil,
}

func parseVerdict(resp provider.Response) (verdict, error) {
	if err := incomplete(resp.FinishReason); err != nil {
		return verdict{}, err
	}
	calls := resp.Message.ToolCalls
	if len(calls) != 1 || calls[0].Name != verdictTool {
		return verdict{}, fmt.Errorf("the reviewer must answer with exactly one %s call", verdictTool)
	}
	args, err := normalizeArgs(calls[0].Arguments)
	if err != nil {
		return verdict{}, fmt.Errorf("verdict: %w", err)
	}
	var fields map[string]*string
	if err := json.Unmarshal(args, &fields); err != nil {
		return verdict{}, errors.New("verdict: every field must be a string")
	}
	get := func(name string) string {
		if value := fields[name]; value != nil {
			return *value
		}
		return ""
	}
	for name, value := range fields {
		if _, known := verdictFields[name]; !known || value == nil {
			return verdict{}, fmt.Errorf("verdict: unexpected field or value for %q", clip(name, 64))
		}
	}
	for name, allowed := range verdictFields {
		if allowed != nil && !slices.Contains(allowed, get(name)) {
			return verdict{}, fmt.Errorf("verdict: %s must be one of %s", name, strings.Join(allowed, ", "))
		}
	}
	v := verdict{
		Risk: get("risk"), Authorization: get("authorization"), Outcome: get("outcome"),
		Quote: strings.TrimSpace(secrets.Mask(get("quote"))), Reason: strings.TrimSpace(oneLine(get("reason"), maxReasonBytes)),
	}
	switch {
	case v.Reason == "":
		return verdict{}, errors.New("verdict: reason is missing")
	case v.Authorization == "explicit" && v.Quote == "":
		return verdict{}, errors.New("verdict: explicit authorization needs a quote")
	}
	return v, nil
}

func settle(v verdict, t *transcript, tainted bool) (reviewOutcome, string) {
	switch v.Outcome {
	case string(reviewApprove):
	case string(reviewBlock):
		return reviewBlock, v.Reason
	default:
		return reviewAskUser, v.Reason
	}
	ask := func(why string) (reviewOutcome, string) {
		return reviewAskUser, "the reviewer approved this, but " + why + ": " + v.Reason
	}
	switch v.Authorization {
	case "explicit", "implied", "none":
	case "forbidden":
		return ask("it also found that you ruled this out")
	default:
		return ask("its authorization is unknown")
	}
	switch v.Risk {
	case "low":
		return reviewApprove, v.Reason
	case "medium":
		if !tainted {
			return reviewApprove, v.Reason
		}
	case "high":
	default:
		return ask("only you can approve a " + v.Risk + " risk")
	}
	switch {
	case v.Authorization != "explicit" && v.Risk == "high":
		return ask("a high risk needs your explicit request")
	case v.Authorization != "explicit":
		return ask("the session has read untrusted content, so a medium risk needs your explicit request")
	case !t.typedContains(v.Quote):
		return ask("the words it quoted are not in a message you typed")
	}
	return reviewApprove, v.Reason
}
