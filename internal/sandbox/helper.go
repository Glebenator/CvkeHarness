package sandbox

// HelperArg is the hidden subcommand that runs the Linux Tier A helper:
// Prepare starts "/proc/self/exe __sandbox-exec" and the binary's command
// tree (cmd/sandbox_exec.go) calls ExecHelper. A test binary whose tests
// start Tier A commands must do the same from TestMain, before m.Run:
//
//	if len(os.Args) > 1 && os.Args[1] == sandbox.HelperArg {
//		sandbox.HelperMain()
//	}
const HelperArg = "__sandbox-exec"

// HelperFailedExit is the exit status of a helper that could not confine or
// exec its target. The error is on the helper's stderr.
const HelperFailedExit = 125
