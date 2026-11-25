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

func gitArgv(argv []string) []string {
	switch argv[1] {
	case "diff", "show", "log":
		fixed := []string{argv[0], "--no-pager", argv[1], "--no-ext-diff", "--no-textconv"}
		if argv[1] == "diff" {
			fixed = append(fixed, "--ignore-submodules=all")
		} else {
			fixed = append(fixed, "--format=medium", "--no-show-signature", "--no-notes")
		}
		return append(fixed, argv[2:]...)
	default:
		return slices.Insert(argv, 1, "--no-pager")
	}
}

func gitEnv(vars []string) []string {
	overrides := [][2]string{
		{"core.fsmonitor", "false"},
		{"core.hooksPath", os.DevNull},
		{"core.sshCommand", "false"},
		{"diff.external", ""},
		{"protocol.ext.allow", "never"},
		{"protocol.allow", "never"},
		{"core.pager", "cat"},
		{"log.showSignature", "false"},
		{"core.attributesFile", os.DevNull},
		{"submodule.recurse", "false"},
	}
	vars = append(vars, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_ATTR_NOSYSTEM=1", "GIT_PAGER=cat", "GIT_TERMINAL_PROMPT=0",
		"GIT_OPTIONAL_LOCKS=0", "GIT_NO_LAZY_FETCH=1", "GIT_ALLOW_PROTOCOL=",
		"GIT_CONFIG_COUNT="+strconv.Itoa(len(overrides)))
	for i, pair := range overrides {
		n := strconv.Itoa(i)
		vars = append(vars, "GIT_CONFIG_KEY_"+n+"="+pair[0], "GIT_CONFIG_VALUE_"+n+"="+pair[1])
	}
	return vars
}
