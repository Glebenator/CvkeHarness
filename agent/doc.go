// Package agent is the single-agent loop: it sends the conversation to the
// Primary model, authorizes every requested tool call through one path,
// runs the tool, bounds and frames its output, and reports progress as
// Events to an Observer (the CLI now, the TUI later). It never prints.
//
// Authorization (dispatch.go, the only caller of tools.Tool.Run):
//
//  1. Arguments must be exactly one JSON object (no duplicate or
//     case-colliding keys, valid UTF-8, nothing after it); Precheck
//     (tools.Prechecker) may refuse outright, Effects must classify the
//     call (errors fail closed). The same argument value goes to Effects,
//     Review and Run.
//  2. securitypolicy.EffectivePolicy.Evaluate decides; the TaintLock (the
//     post-taint lock below by default) may only make that stricter.
//  3. deny: the model is told and a tool.denied audit event is written.
//     A tools.Reviewer is reviewed on every other path. allow: the tool
//     runs. ask: an approval.EffectCard (the tool's Reviewer card, or a
//     conservative Tier 2 card) carrying the session's taint goes to the
//     approval.Broker with the Authority scope digest; an approval given
//     below the card's tier is refused. The action is then derived again
//     and must match what was reviewed; only then is a single-use grant
//     minted, and it is consumed before Run (the shell tool consumes its
//     own inside Run, see tools.ShellTool and tools.WithGrantRequired). A
//     minted grant the run did not consume is revoked.
//
// Bounds: model calls and tool calls per turn, a byte cap per tool result,
// a context budget (see trimContext), per-call timeouts and ctx
// cancellation. Tool output is untrusted: it is masked, framed with
// nonce-tagged markers naming the tool and its taint, and every Taint label
// joins the session's taint record, which every later card carries (Tier 2
// by approval.MinimumTier).
//
// # Post-taint lock
//
// A session is tainted once any tool result carried content a third party
// can write (the rule is in internal/shell/taint.go): web results, the
// journal and service status, files under log directories or named *.log,
// files under shared temp locations, ssh output, and the output of any
// shell command that was not direct-exec. From then on, for the rest of
// the session, the default lock applies:
//
//   - A call whose effects are all commands.read runs exactly as the policy
//     says: reading more is how the operator investigates.
//   - memory.write (memory_remember) is not escalated either; the memory
//     layer stores a tainted session's write as candidate/untrusted, which
//     is never retrieved as operational memory.
//   - Any other effect (mutating, network, remote, scheduled, privilege,
//     credential, and any setting the lock does not know) turns allow into
//     ask when an operator is present, and allow or ask into deny in an
//     unattended run. Every card in a tainted session is Tier 2 (the target
//     is re-typed) and shows [TAINTED BY: <source>].
//
// The lock never loosens a decision and nothing clears taint: there is no
// declassify operation in v2.0. Text the model derives from tainted
// content (a summary, a file it wrote and read back, the output of a clean
// tool) does not make the session clean; only a new session starts clean.
// The first tainted result emits one notice saying so. v2.0 has no
// session-wide reuse of approvals (approval.reuse_this_session is not
// implemented: every ask prompts and every grant is single-use); a future
// reuse feature must consult the lock and stay off in a tainted session.
//
// What the lock does not defend against: a model fooled into a harmful
// sequence of read-class calls (reading a credential-free file and quoting
// it back to the user, for instance), and injected text that arrives
// through a source the rule treats as trusted and so taints nothing:
// ordinary local files read by file_read, file_search or a direct shell
// command (a repository, /etc, a home directory), local system-state
// commands (ps, df, uname ...), service_inspect other than systemctl
// status on Linux, service_manage output other than its journal excerpt,
// system_cron_manage listings, recovery_manage previews and results,
// memory_recall, and the user's own prompt. Content planted in those
// places reaches the model untainted and is limited only by the policy
// itself.
//
// Plan sections 1 (no 8-role routing; Primary + Fast/Advisor only), 2.3,
// 2.6 (post-taint lock) and 2.7. Implemented by S1-13 and S3-06.
package agent
