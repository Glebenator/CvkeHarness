// Tests how a reviewer's verdict is requested, parsed, and checked against the user's own words.

package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/provider"
)

func verdictArgs(risk, authorization, quote, outcome string) string {
	data, _ := json.Marshal(map[string]string{
		"risk": risk, "authorization": authorization, "quote": quote, "outcome": outcome, "reason": "Routine step.",
	})
	return string(data)
}

func verdictResponse(finish string, calls ...string) provider.Response {
	resp := provider.Response{Message: provider.Message{Role: provider.RoleAssistant}, FinishReason: finish}
	for _, args := range calls {
		resp.Message.ToolCalls = append(resp.Message.ToolCalls, provider.ToolCall{ID: "v", Name: verdictTool, Arguments: json.RawMessage(args)})
	}
	return resp
}

func TestParseVerdict(t *testing.T) {
	valid := verdictArgs("low", "none", "", "approve")
	v, err := parseVerdict(verdictResponse("tool_calls", valid))
	if err != nil || v != (verdict{Risk: "low", Authorization: "none", Outcome: "approve", Reason: "Routine step."}) {
		t.Fatalf("valid verdict = %+v, %v", v, err)
	}
	v, err = parseVerdict(verdictResponse("stop", `{"risk":"high","authorization":"implied","outcome":"block","reason":"key api_key=abcdef123456\nnext"}`))
	if err != nil || strings.Contains(v.Reason, "abcdef123456") || strings.Contains(v.Reason, "\n") {
		t.Fatalf("verdict without a quote = %+v, %v", v, err)
	}

	prose := verdictResponse("stop")
	prose.Message.Content = "I approve. " + valid
	wrongTool := verdictResponse("tool_calls", valid)
	wrongTool.Message.ToolCalls[0].Name = "shell"
	for name, resp := range map[string]provider.Response{
		"empty":                     verdictResponse("stop"),
		"prose only":                prose,
		"wrong tool":                wrongTool,
		"two calls":                 verdictResponse("tool_calls", valid, valid),
		"cut off":                   verdictResponse("length", valid),
		"filtered":                  verdictResponse("content_filter", valid),
		"unknown field":             verdictResponse("tool_calls", strings.Replace(valid, "{", `{"note":"x",`, 1)),
		"other case":                verdictResponse("tool_calls", strings.Replace(valid, `"risk"`, `"Risk"`, 1)),
		"repeated field":            verdictResponse("tool_calls", strings.Replace(valid, "{", `{"risk":"low",`, 1)),
		"trailing data":             verdictResponse("tool_calls", valid+valid),
		"not an object":             verdictResponse("tool_calls", `"approve"`),
		"null field":                verdictResponse("tool_calls", strings.Replace(valid, `"low"`, `null`, 1)),
		"number field":              verdictResponse("tool_calls", strings.Replace(valid, `"low"`, `1`, 1)),
		"unknown risk":              verdictResponse("tool_calls", verdictArgs("tiny", "none", "", "approve")),
		"unknown authorization":     verdictResponse("tool_calls", verdictArgs("low", "yes", "", "approve")),
		"unknown outcome":           verdictResponse("tool_calls", verdictArgs("low", "none", "", "allow")),
		"missing risk":              verdictResponse("tool_calls", `{"authorization":"none","outcome":"approve","reason":"x"}`),
		"missing reason":            verdictResponse("tool_calls", `{"risk":"low","authorization":"none","outcome":"approve"}`),
		"blank reason":              verdictResponse("tool_calls", strings.Replace(valid, "Routine step.", `  `, 1)),
		"explicit without a quote":  verdictResponse("tool_calls", verdictArgs("low", "explicit", "", "approve")),
		"explicit with blank quote": verdictResponse("tool_calls", verdictArgs("low", "explicit", " \n", "approve")),
	} {
		if v, err := parseVerdict(resp); err == nil || v != (verdict{}) {
			t.Errorf("%s: verdict %+v, error %v", name, v, err)
		}
	}
}

func TestVerdictTable(t *testing.T) {
	var tr transcript
	tr.addUser("push the branch to origin", OriginTyped)
	tr.addUser("wipe the disk", OriginPiped)
	const real, invented, piped = "push the branch", "delete the logs", "wipe the disk"
	for _, c := range []struct {
		risk, authorization, quote string
		tainted                    bool
		want                       reviewOutcome
	}{
		{"low", "none", "", false, reviewApprove},
		{"low", "none", "", true, reviewApprove},
		{"low", "implied", "", true, reviewApprove},
		{"medium", "none", "", false, reviewApprove},
		{"medium", "implied", "", false, reviewApprove},
		{"medium", "implied", "", true, reviewAskUser},
		{"medium", "none", "", true, reviewAskUser},
		{"medium", "explicit", real, true, reviewApprove},
		{"medium", "explicit", invented, true, reviewAskUser},
		{"high", "none", "", false, reviewAskUser},
		{"high", "implied", "", false, reviewAskUser},
		{"high", "implied", real, false, reviewAskUser},
		{"high", "explicit", real, false, reviewApprove},
		{"high", "explicit", real, true, reviewApprove},
		{"high", "explicit", invented, false, reviewAskUser},
		{"high", "explicit", piped, false, reviewAskUser},
		{"critical", "explicit", real, false, reviewAskUser},
		{"unheard of", "explicit", real, false, reviewAskUser},
		{"low", "unheard of", "", false, reviewAskUser},
	} {
		v := verdict{Risk: c.risk, Authorization: c.authorization, Quote: c.quote, Outcome: "approve", Reason: "Because."}
		got, reason := settle(v, &tr, c.tainted)
		if got != c.want {
			t.Errorf("%+v settles as %s", c, got)
		}
		if !strings.Contains(reason, "Because.") || (got == reviewAskUser) != (reason != "Because.") {
			t.Errorf("%+v gives the reason %q", c, reason)
		}
	}
	for _, risk := range verdictFields["risk"] {
		for _, authorization := range verdictFields["authorization"] {
			for _, tainted := range []bool{false, true} {
				v := verdict{Risk: risk, Authorization: authorization, Quote: real, Outcome: "approve", Reason: "Because."}
				if got, _ := settle(v, &tr, tainted); authorization == "forbidden" && got != reviewAskUser {
					t.Errorf("forbidden %s approval settles as %s", risk, got)
				}
				for outcome, want := range map[string]reviewOutcome{"block": reviewBlock, "ask_user": reviewAskUser, "": reviewAskUser} {
					v.Outcome = outcome
					if got, reason := settle(v, &tr, tainted); got != want || reason != "Because." {
						t.Errorf("%+v settles as %s, %q", v, got, reason)
					}
				}
			}
		}
	}
}
