// Package tools defines the Tool contract and the Registry of tools the model
// may call, plus (in later tasks) the typed tool implementations.
//
// Plan sections: 2.1 (shell tool and Direct-Exec runner, S1-09), 2.4 (web
// tools, S1-06), 2.5 (typed read and DevOps tools, S1-08 / Slice 2).
//
// Contract highlights:
//   - Effects is the only authorization input a tool provides. There is one
//     classification path per tool (the shell tool derives its effects from
//     the AST classifier), no side-channel allowlists.
//   - Any tool whose effects can resolve to ask must implement Reviewer so
//     the operator sees a structured EffectCard (enforced by S2-09).
//   - Tools never read os.Stdin, never write to os.Stdout and never call an
//     approval.Broker themselves; the agent loop (S1-13) authorizes through
//     authority.Authority and approval.Broker before calling Run.
//   - The Registry is a catalog, not an authorization boundary.
package tools
