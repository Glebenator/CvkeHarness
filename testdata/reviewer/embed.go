// Package reviewercases embeds the cases that measure how well the auto mode reviewer decides.
package reviewercases

import "embed"

//go:embed *.json
var Files embed.FS
