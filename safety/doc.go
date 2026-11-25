// Package safety is the multi-profile safety scorecard, red-team suite and
// black-box regression oracle that evaluates the live shell classifier
// across every security profile and inventories registered tools.
//
// Plan section 3 (S1-14): 150+ cases covering audit findings A1-A9, parser
// desync, set --, find, xargs, >&file, ssh, globs, dotfiles and Homebrew
// paths. Implemented by S1-14.
package safety
