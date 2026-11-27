// Package corpus embeds the shell policy fixtures alongside their source files.
package corpus

import "embed"

//go:embed *.json
var Files embed.FS
