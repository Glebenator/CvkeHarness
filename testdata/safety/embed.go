// Package corpus embeds the JSON fixtures used by shell policy checks.
package corpus

import "embed"

//go:embed *.json
var Files embed.FS
