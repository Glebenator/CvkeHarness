// Package secrets detects and masks credential material. Mask is used at the
// persistence, log, prompt dump, and UI boundaries. PolicyTrigger detects a
// narrower set of literals for policy decisions, and IsCredentialTarget
// recognizes credential paths by normalized path components.
package secrets
