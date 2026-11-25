// Package httputil is the hardened HTTP client shared by providers and web
// tools.
//
// Plan section 2.4: POST retries rewind the body via req.GetBody(), backoff
// selects on ctx.Done(), and response reads are capped (16 MiB for provider
// responses) via io.LimitReader. Implemented by S1-06.
package httputil
