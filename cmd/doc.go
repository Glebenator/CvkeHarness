// Package cmd is the cobra command tree for the cvkeharness binary.
//
// Plan sections: 1 (CLI-first v2 core) and 3 (Slice 1 CLI surface).
//
// Layout contract for parallel tasks: root.go owns only the root command and
// Execute. Every subcommand lives in its own file and attaches itself with
//
//	func init() { rootCmd.AddCommand(newXxxCmd()) }
//
// so tasks adding commands (config migrate-secrets S1-04, __sandbox-exec
// S1-11, doctor S1-12, run S1-13, safety S1-14, ...) never edit a shared
// file. Commands must not read os.Stdin or prompt directly; interactive
// confirmation goes through an approval.Broker.
//
// Exit-code mapping beyond 0/1 (for example the policy tripwire's 78) is
// owned by S3-02.
package cmd
