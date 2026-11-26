// Package agent is the single-agent loop: it sends the conversation to the
// Primary model, authorizes every requested tool call through one path,
// runs the tool, bounds and frames its output, and reports progress as
// Events to an Observer (the CLI now, the TUI later). It never prints.
//
// Authorization (dispatch.go, the only caller of tools.Tool.Run):
//
//  1. Arguments must be one JSON object; Precheck (tools.Prechecker) may
//     refuse outright, Effects must classify the call (errors fail closed).
//  2. securitypolicy.EffectivePolicy.Evaluate decides; the TaintLock seam
//     (S3-06) may only make that stricter.
//  3. deny: the model is told and a tool.denied audit event is written.
//     allow: the tool runs. ask: an approval.EffectCard (the tool's
//     Reviewer card, or a conservative Tier 2 card) carrying the session's
//     taint goes to the approval.Broker with the Authority scope digest;
//     on approval a single-use grant is minted and consumed (the shell
//     tool consumes its own, see tools.ShellTool) before Run.
//
// Bounds: model calls and tool calls per turn, a byte cap per tool result,
// a context budget (see trimContext), per-call timeouts and ctx
// cancellation. Tool output is untrusted: it is masked, framed with
// nonce-tagged markers naming the tool and its taint, and every Taint label
// joins the session's taint record, which every later card carries (Tier 2
// by approval.MinimumTier).
//
// Plan sections 1 (no 8-role routing; Primary + Fast/Advisor only), 2.3,
// 2.6 (taint seam) and 2.7. Implemented by S1-13.
package agent
