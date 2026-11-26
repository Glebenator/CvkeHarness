// Package cmd is the cobra command tree for the cvkeharness binary.
//
// Plan sections: 1 (CLI-first v2 core) and 3 (Slice 1 CLI surface).
//
// Layout contract for parallel tasks: root.go owns only the root command and
// Execute. Every subcommand lives in its own file and attaches itself with
//
//	func init() { rootCmd.AddCommand(newXxxCmd()) }
//
// so tasks adding commands (config init S1-04, __sandbox-exec
// S1-11, doctor S1-12, run S1-13, safety S1-14, ...) never edit a shared
// file. Commands use the command's InOrStdin/OutOrStdout/ErrOrStderr, never
// os.Stdin/os.Stdout directly, and never prompt for confirmation
// themselves; interactive confirmation goes through an approval.Broker.
//
// Exit codes: 0 ok, 1 error, and any code an error carries through an
// ExitCode() int method (run uses ExitUsage = 2). ExitPolicyTripwire (78) is
// reserved for the policy tripwire, owned by S3-02.
package cmd
