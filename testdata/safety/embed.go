// Package corpus embeds the shell policy fixtures alongside their source files.
package corpus

import "embed"

// Files contains the JSON case files.
//
//go:embed *.json
var Files embed.FS
