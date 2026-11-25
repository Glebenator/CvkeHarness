package securitypolicy

// Effect is one classified consequence of a proposed action, expressed
// against a policy setting ID (for example SettingFileDelete). Tools and the
// shell classifier declare effects; the effective policy turns each effect
// into a Decision and the strictest decision wins (deny > ask > allow).
//
// Effect is the shared vocabulary between tools/, the shell classifier
// (S1-09), approval Effect Cards and authority grants (whose effect digest is
// computed over the declared effects). Evaluation helpers over a set of
// effects belong to S1-02.
type Effect struct {
	// Setting is a policy setting ID from Catalog(), never free text.
	Setting string `json:"setting"`
	// Detail is a short human-readable explanation of why the effect applies.
	Detail string `json:"detail,omitempty"`
	// Target is the concrete object affected (path, unit, host, image, ...),
	// when known. It is untrusted display data.
	Target string `json:"target,omitempty"`
}
