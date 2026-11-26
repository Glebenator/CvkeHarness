package shell

import (
	"os"
	"slices"
	"strconv"
)

func sshArgv(argv []string) []string {
	fixed := []string{argv[0], "-F", os.DevNull, "-T",
		"-o", "BatchMode=yes", "-o", "ClearAllForwardings=yes",
		"-o", "PermitLocalCommand=no", "-o", "StrictHostKeyChecking=yes",
		"-o", "UpdateHostKeys=no", "-o", "ForwardAgent=no", "-o", "ForwardX11=no"}
	return append(fixed, argv[1:]...)
}

// gitOverrides neutralise every program a repository, the user's config or
// an attribute could make an admitted read verb start. They are passed as
// -c arguments (honoured by every git) and as GIT_CONFIG_* variables (git
// 2.31+, inherited by any child git). Repository configuration cannot win
// over either.
//
// The diff-capable verbs additionally get --no-ext-diff, --no-textconv and
// --ignore-submodules=all (gitArgv): the flags only bind the process they
// are given to, and diff.submodule=diff used to make git show spawn a child
// git diff inside a submodule without them, which ran that submodule's
// attribute-selected diff driver (S1-09 review C1). With submodules ignored
// and diff.submodule=short no child diff is started at all.
//
// diff.external is deliberately not overridden: an empty value makes a
// child diff try to execute "" on an ordinary repository, and --no-ext-diff
// already disables it for the only diff that runs.
var gitOverrides = [][2]string{
	{"core.fsmonitor", "false"},
	{"core.hooksPath", os.DevNull},
	{"core.sshCommand", "false"},
	{"core.pager", "cat"},
	{"core.attributesFile", os.DevNull},
	{"protocol.ext.allow", "never"},
	{"protocol.allow", "never"},
	{"log.showSignature", "false"},
	{"gpg.program", "false"},
	{"gpg.ssh.program", "false"},
	{"gpg.x509.program", "false"},
	{"submodule.recurse", "false"},
	{"diff.submodule", "short"},
	{"diff.ignoreSubmodules", "all"},
	{"status.submoduleSummary", "false"},
	{"column.ui", "never"},
}

func gitArgv(argv []string) []string {
	out := []string{argv[0], "--no-pager"}
	for _, kv := range gitOverrides {
		out = append(out, "-c", kv[0]+"="+kv[1])
	}
	verb := argv[1]
	out = append(out, verb)
	switch verb {
	case "diff", "show", "log":
		out = append(out, "--no-ext-diff", "--no-textconv", "--ignore-submodules=all")
		if verb != "diff" {
			out = append(out, "--format=medium", "--no-show-signature", "--no-notes")
		}
	}
	return append(out, slices.Clone(argv[2:])...)
}

func gitEnv(vars []string) []string {
	vars = append(vars, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_ATTR_NOSYSTEM=1", "GIT_PAGER=cat", "GIT_TERMINAL_PROMPT=0",
		"GIT_OPTIONAL_LOCKS=0", "GIT_NO_LAZY_FETCH=1", "GIT_ALLOW_PROTOCOL=",
		"GIT_CONFIG_COUNT="+strconv.Itoa(len(gitOverrides)))
	for i, pair := range gitOverrides {
		n := strconv.Itoa(i)
		vars = append(vars, "GIT_CONFIG_KEY_"+n+"="+pair[0], "GIT_CONFIG_VALUE_"+n+"="+pair[1])
	}
	return vars
}
