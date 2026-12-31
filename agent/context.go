// Measures conversation size and trims earlier tool output to fit the context budget.

package agent

import "github.com/glebenator/cvkeharness/provider"

const elidedResult = "[tool result elided by the harness to fit the context budget]"

type trimResult struct {
	messages []provider.Message
	userIdx  int
	elided   int
	dropped  int
}

func messageBytes(m provider.Message) int {
	n := len(m.Content) + len(m.ToolCallID) + 16
	for _, c := range m.ToolCalls {
		n += len(c.ID) + len(c.Name) + len(c.Arguments)
	}
	for _, raw := range m.Native {
		n += len(raw)
	}
	return n
}

func totalBytes(msgs []provider.Message) int {
	n := 0
	for _, m := range msgs {
		n += messageBytes(m)
	}
	return n
}

func trimContext(msgs []provider.Message, userIdx, budget int) (trimResult, bool) {
	total := totalBytes(msgs)
	if total <= budget {
		return trimResult{messages: msgs, userIdx: userIdx}, true
	}
	out := append([]provider.Message(nil), msgs...)
	res := trimResult{userIdx: userIdx}
	for i := range out {
		if total <= budget {
			break
		}
		if out[i].Role != provider.RoleTool || out[i].Content == elidedResult {
			continue
		}
		if len(out[i].Content) <= len(elidedResult) {
			continue
		}
		before := messageBytes(out[i])
		out[i].Content = elidedResult
		total += messageBytes(out[i]) - before
		res.elided++
	}
	for total > budget && res.userIdx > 1 {
		end := 2
		for end < res.userIdx && out[end].Role != provider.RoleUser {
			end++
		}
		for _, m := range out[1:end] {
			total -= messageBytes(m)
		}
		res.dropped += end - 1
		out = append(out[:1], out[end:]...)
		res.userIdx -= end - 1
	}
	res.messages = out
	return res, total <= budget
}
