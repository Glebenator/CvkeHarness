// Embeds the policy text the auto mode reviewer follows and derives its version.

package reviewpolicy

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
)

//go:embed policy.md
var Text string

var Version = version(Text)

func version(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])[:12]
}
