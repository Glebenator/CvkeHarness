// Package provider abstracts LLM chat APIs: streaming chat completion with
// tool calls, and the two model bindings v2 supports.
//
// Plan sections: 1 (eliminate 8-role model bloat), 2.4 (16 MiB response cap,
// hardened HTTP client) and 2.7 (Primary + Fast/Advisor model selection).
//
// Only two bindings exist: Primary runs the agent loop; Fast doubles as the
// Advisor that explains approvals. There is no planner/curator/judge routing.
// Concrete providers (OpenAI-compatible, Codex, ...) and their HTTP layer
// are S1-06; config-side model selection and secret_ref API keys are S1-04.
package provider
