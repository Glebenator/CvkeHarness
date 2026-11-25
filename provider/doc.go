// Package provider abstracts LLM chat APIs: streaming chat completion with
// tool calls, and the two model bindings v2 supports.
//
// Plan sections: 1 (eliminate 8-role model bloat), 2.4 (16 MiB response cap,
// hardened HTTP client) and 2.7 (Primary + Fast/Advisor model selection).
//
// Only two bindings exist: Primary runs the agent loop; Fast doubles as the
// Advisor that explains approvals. There is no planner/curator/judge routing.
// Concrete providers: OpenAI (any chat-completions endpoint, including
// OpenRouter and local servers, via OpenAIConfig.BaseURL) and Anthropic
// (Messages API). Both stream over SSE, cap every response read at
// httputil.MaxProviderResponseBytes, and take already-resolved API keys;
// config-side model selection and secret_ref resolution are S1-04.
package provider
