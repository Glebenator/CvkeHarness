// Defines the classified effect passed to policy evaluation.

package securitypolicy

type Effect struct {
	Setting string `json:"setting"`
	Detail  string `json:"detail,omitempty"`
	Target  string `json:"target,omitempty"`
}
