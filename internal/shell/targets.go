// Extracts service, package, container, and Kubernetes resource targets from command arguments.

package shell

import (
	"slices"
	"strings"
)

const maxOperationTargets = 16

const ContainerStorageDeletion = "container storage deletion"

func (a *analyzer) operationEffects(setting, detail string, targets []string) {
	count := 0
	seen := make(map[string]bool)
	for _, target := range targets {
		if target == "" || target == "-" || strings.Contains(target, dynMark) || seen[target] {
			continue
		}
		a.add(setting, detail, target)
		seen[target] = true
		count++
		if count == maxOperationTargets {
			break
		}
	}
	if count == 0 {
		a.add(setting, detail, "")
	}
}

func valueOptions(short string, long ...string) optGrammar {
	g := optGrammar{value: short, long: make(map[string]optKind, len(long))}
	for _, name := range long {
		g.long[name] = optValue
	}
	return g
}

var systemctlOptions = valueOptions("HMpt",
	"host", "machine", "property", "type", "state", "signal", "kill-whom", "job-mode", "root", "image", "lines", "output")

func serviceTargets(command string, args []string) []string {
	switch command {
	case "systemctl":
		_, operands := scanPermuted(systemctlOptions, args)
		if len(operands) == 0 {
			return nil
		}
		switch operands[0] {
		case "start", "stop", "restart", "try-restart", "reload", "reload-or-restart", "try-reload-or-restart",
			"enable", "disable", "reenable", "mask", "unmask", "preset", "isolate", "link", "revert",
			"status", "show", "cat", "reset-failed", "is-active", "is-enabled", "is-failed", "edit", "kill":
			return operands[1:]
		case "set-property":
			return firstTarget(operands[1:])
		}
	case "launchctl":
		operands := looseOperands(args)
		if len(operands) == 0 {
			return nil
		}
		switch operands[0] {
		case "bootstrap", "bootout":
			if len(operands) > 2 {
				return operands[2:]
			}
			return operands[1:]
		case "kill":
			if len(operands) > 2 {
				return firstTarget(operands[2:])
			}
		case "kickstart", "enable", "disable", "print", "blame", "start", "stop", "remove":
			return firstTarget(operands[1:])
		case "load", "unload":
			return operands[1:]
		}
	case "service":
		if len(args) >= 2 && !strings.HasPrefix(args[0], "-") && !strings.HasPrefix(args[1], "-") {
			return args[:1]
		}
	case "journalctl":
		return optionTargets(args, "-u", "--unit")
	}
	return nil
}

func serviceReadOnly(command string, args []string) bool {
	if len(args) > 0 && slices.ContainsFunc(args, func(s string) bool { return strings.Contains(s, dynMark) }) {
		return false
	}
	switch command {
	case "journalctl":
		for _, arg := range args {
			switch {
			case arg == "--rotate", arg == "--flush", arg == "--sync", arg == "--relinquish-var",
				arg == "--smart-relinquish-var", arg == "--setup-keys", arg == "--update-catalog",
				strings.HasPrefix(arg, "--vacuum"):
				return false
			}
		}
		return true
	case "systemctl":
		opts, operands := scanPermuted(systemctlOptions, args)
		if hasOption(opts, "H", "--host", "M", "--machine") {
			return false
		}
		if len(operands) == 0 {
			return hasOption(opts, "h", "--help", "--version")
		}
		switch operands[0] {
		case "status", "show", "cat", "list-units", "list-unit-files", "list-sockets", "list-timers",
			"list-dependencies", "list-jobs", "list-machines", "is-active", "is-enabled", "is-failed",
			"is-system-running", "get-default", "help":
			return true
		}
	case "service":
		if len(args) == 1 && args[0] == "--status-all" {
			return true
		}
		return len(args) >= 2 && !strings.HasPrefix(args[0], "-") && args[1] == "status"
	case "launchctl":
		operands := looseOperands(args)
		if len(operands) == 0 {
			return slices.ContainsFunc(args, func(s string) bool { return s == "-h" || s == "--help" || s == "--version" })
		}
		switch operands[0] {
		case "list", "print", "print-disabled", "blame", "version", "help", "procinfo", "dumpstate":
			return true
		}
	}
	return false
}

func packageReadOnly(command string, args []string) (readOnly, network bool) {
	if len(args) == 0 || slices.ContainsFunc(args, func(s string) bool { return strings.Contains(s, dynMark) }) {
		return false, false
	}
	if len(args) == 1 {
		switch args[0] {
		case "--version", "-V", "-v", "--help", "-h", "help":
			return true, false
		case "version":
			if command != "npm" && command != "pnpm" && command != "yarn" {
				return true, false
			}
		}
	}
	var operands []string
	if grammar, ok := packageOptions[command]; ok {
		_, operands = scanPermuted(grammar, args)
	} else {
		operands = looseOperands(args)
	}
	if len(operands) == 0 {
		for _, arg := range args {
			if arg == "--version" || arg == "--help" || arg == "-h" {
				return true, false
			}
			if command == "brew" && (arg == "--prefix" || arg == "--cellar" || arg == "--repository") {
				return true, false
			}
		}
		return false, false
	}
	verb := operands[0]
	switch command {
	case "brew":
		switch verb {
		case "list", "ls", "info", "deps", "uses", "leaves", "config", "doctor", "desc", "help":
			return true, false
		case "search", "outdated":
			return true, true
		}
	case "apt", "apt-get":
		switch verb {
		case "list", "show", "depends", "rdepends", "policy", "search":
			return true, false
		}
	case "dnf", "yum":
		switch verb {
		case "list", "info", "search", "provides", "repolist", "deplist", "repoquery", "needs-restarting":
			return true, false
		case "check-update":
			return true, true
		}
	case "apk":
		switch verb {
		case "info", "list", "version", "policy", "search", "dot":
			return true, false
		}
	case "pip", "pip3":
		switch verb {
		case "list", "show", "freeze", "check", "inspect", "debug":
			return true, false
		}
	case "npm", "pnpm", "yarn":
		switch verb {
		case "list", "ls", "why", "explain", "root", "prefix", "bin":
			return true, false
		case "view", "info", "outdated", "search":
			return true, true
		}
	case "gem":
		switch verb {
		case "list", "info", "which", "environment", "contents", "dependency":
			return true, false
		}
	case "cargo":
		switch verb {
		case "metadata", "tree", "pkgid", "locate-project", "read-manifest":
			return true, false
		}
	}
	return false, false
}

func containerReadOnly(args []string) (readOnly, remoteDaemon bool) {
	if slices.ContainsFunc(args, func(s string) bool { return strings.Contains(s, dynMark) }) {
		return false, false
	}
	opts, start, _ := scanOptions(dockerGlobalOptions, args)
	remoteDaemon = hasOption(opts, "H", "--host", "c", "--context")
	rest := args[start:]
	if len(rest) == 0 {
		return hasOption(opts, "v", "--version", "h", "--help"), remoteDaemon
	}
	switch rest[0] {
	case "version", "info", "ps", "images", "logs", "inspect", "stats", "top", "port", "diff", "history", "events", "help":
		return true, remoteDaemon
	case "container", "image", "volume", "network", "node", "service", "stack", "plugin", "builder", "context", "system":
		if len(rest) < 2 {
			return false, remoteDaemon
		}
		switch rest[1] {
		case "ls", "list", "ps", "inspect", "logs", "top", "port", "stats", "diff", "history", "df", "info", "version", "events", "show", "services", "help", "--help":
			return true, remoteDaemon
		}
	case "compose":
		_, subStart, _ := scanOptions(composeOptions, rest[1:])
		sub := rest[1+subStart:]
		if len(sub) == 0 {
			return false, remoteDaemon
		}
		switch sub[0] {
		case "ps", "ls", "logs", "images", "top", "port", "version", "events", "config", "help", "--help":
			return true, remoteDaemon
		}
	}
	return false, remoteDaemon
}

func clusterReadOnly(args []string) (readOnly, localOnly bool) {
	if slices.ContainsFunc(args, func(s string) bool { return strings.Contains(s, dynMark) }) {
		return false, false
	}
	for i, arg := range args {
		if arg == "--" {
			args = args[:i]
			break
		}
	}
	opts, operands := scanPermuted(kubectlOptions, args)
	if len(operands) == 0 {
		return hasOption(opts, "h", "--help", "--version"), true
	}
	switch operands[0] {
	case "version":
		client := hasOption(opts, "--client")
		return true, client
	case "get", "describe", "logs", "top", "explain", "api-resources", "api-versions", "cluster-info", "diff", "help":
		return true, false
	case "rollout":
		if len(operands) > 1 && (operands[1] == "status" || operands[1] == "history") {
			return true, false
		}
	case "auth":
		if len(operands) > 1 && operands[1] == "can-i" {
			return true, false
		}
	}
	return false, false
}

func firstTarget(operands []string) []string {
	return operands[:min(1, len(operands))]
}

var packageOptions = map[string]optGrammar{
	"apt":     valueOptions("oct", "option", "config-file", "target-release", "default-release", "host-architecture", "snapshot"),
	"apt-get": valueOptions("oct", "option", "config-file", "target-release", "default-release", "host-architecture", "snapshot"),
	"dnf": valueOptions("cRx", "config", "releasever", "installroot", "setopt", "enablerepo", "disablerepo", "exclude",
		"repo", "repofrompath", "enableplugin", "disableplugin"),
	"yum": valueOptions("cRx", "config", "releasever", "installroot", "setopt", "enablerepo", "disablerepo", "exclude",
		"enableplugin", "disableplugin"),
	"brew": valueOptions("", "formula-from", "cask-from", "language"),
}

func packageTargets(command string, args []string) []string {
	grammar, ok := packageOptions[command]
	if !ok {
		return firstTarget(looseOperands(args))
	}
	_, operands := scanPermuted(grammar, args)
	if len(operands) == 0 {
		return nil
	}
	switch operands[0] {
	case "install", "reinstall", "uninstall", "remove", "purge", "upgrade", "dist-upgrade", "full-upgrade", "update-to",
		"downgrade", "autoremove", "download", "build-dep", "source", "fetch", "link", "unlink", "pin", "unpin", "swap",
		"show", "list", "info":
		return operands[1:]
	case "update":
		if command == "dnf" || command == "yum" {
			return operands[1:]
		}
	}
	return nil
}

var (
	dockerGlobalOptions = valueOptions("Hcl", "host", "context", "config", "log-level", "tlscacert", "tlscert", "tlskey")
	dockerOptions       = valueOptions("teuwals", "time", "timeout", "signal", "env", "env-file", "user", "workdir", "platform",
		"format", "filter", "since", "until", "tail", "detach-keys", "change", "output", "cpus", "memory", "restart")
	dockerRunOptions = valueOptions("aehilmpuvw", "name", "attach", "env", "env-file", "user", "workdir", "platform", "publish",
		"volume", "mount", "entrypoint", "network", "restart", "label", "hostname", "memory", "cpus", "cap-add", "cap-drop")
	composeOptions = valueOptions("fpteuvw", "file", "project-name", "project-directory", "env-file", "profile", "parallel",
		"timeout", "scale", "wait-timeout", "exit-code-from", "attach", "no-attach", "index", "user", "workdir", "env", "publish",
		"volume", "name", "entrypoint", "since", "until", "tail", "format", "signal")
)

func containerTargets(args []string) []string {
	_, start, _ := scanOptions(dockerGlobalOptions, args)
	args = args[start:]
	if len(args) == 0 {
		return nil
	}
	switch args[0] {
	case "container", "image", "volume", "network":
		args = args[1:]
	case "compose":
		_, start, _ := scanOptions(composeOptions, args[1:])
		args = args[1+start:]
		if len(args) == 0 {
			return nil
		}
		switch args[0] {
		case "up", "down", "start", "stop", "restart", "kill", "rm", "pause", "unpause", "pull", "push", "build", "create",
			"logs", "ps", "top", "wait":
			_, services := scanPermuted(composeOptions, args[1:])
			return services
		case "exec", "run", "port":
			_, first, _ := scanOptions(composeOptions, args[1:])
			return firstTarget(args[1+first:])
		}
		return nil
	}
	if len(args) == 0 {
		return nil
	}
	switch args[0] {
	case "start", "stop", "restart", "kill", "rm", "rmi", "pause", "unpause", "inspect", "wait", "update", "stats", "tag", "rename":
		_, names := scanPermuted(dockerOptions, args[1:])
		return names
	case "exec", "attach", "logs", "top", "port", "pull", "push":
		_, first, _ := scanOptions(dockerOptions, args[1:])
		return firstTarget(args[1+first:])
	case "run", "create":
		opts, first, _ := scanOptions(dockerRunOptions, args[1:])
		if name := optionValue(opts, "--name"); name != "" {
			return []string{name}
		}
		return firstTarget(args[1+first:])
	}
	return nil
}

var kubectlOptions = valueOptions("nlfkopcsv",
	"namespace", "selector", "filename", "kustomize", "output", "context", "cluster", "user", "server", "kubeconfig",
	"as", "as-group", "request-timeout", "field-selector", "replicas", "resource-version", "timeout", "grace-period",
	"cascade", "dry-run", "container", "for", "type", "patch", "patch-file", "revision", "to-revision", "from",
	"field-manager", "subresource", "sort-by", "tail", "since", "since-time", "limit-bytes",
	"image", "generator", "port", "target-port", "tcp", "from-file", "from-literal", "from-env-file")

func clusterTargets(args []string) []string {
	for i, arg := range args {
		if arg == "--" {
			args = args[:i]
			break
		}
	}
	_, operands := scanPermuted(kubectlOptions, args)
	if len(operands) < 2 {
		return nil
	}
	verb, operands := operands[0], operands[1:]
	switch verb {
	case "rollout":
		switch operands[0] {
		case "restart", "undo", "pause", "resume", "status", "history":
			operands = operands[1:]
		default:
			return nil
		}
	case "set":
		switch operands[0] {
		case "image", "env", "resources", "serviceaccount", "subject", "selector":
			operands = operands[1:]
		default:
			return nil
		}
	case "create":
		if len(operands) >= 3 && (operands[0] == "secret" || operands[0] == "service") {
			operands = []string{operands[0], operands[2]}
		}
		operands = operands[:min(2, len(operands))]
	case "get", "describe", "delete", "edit", "scale", "patch", "label", "annotate", "wait", "replace":
	case "exec", "logs", "attach", "port-forward":
		if strings.Contains(operands[0], "/") {
			return firstTarget(operands)
		}
		return []string{"pod/" + operands[0]}
	default:
		return nil
	}
	if len(operands) == 0 {
		return nil
	}
	if strings.Contains(operands[0], "/") {
		var names []string
		for _, operand := range operands {
			if !strings.Contains(operand, "/") || strings.Contains(operand, "=") {
				break
			}
			names = append(names, operand)
		}
		return names
	}
	resource := operands[0]
	if strings.Contains(resource, ",") {
		return nil
	}
	var names []string
	for _, name := range operands[1:] {
		if strings.ContainsAny(name, "=/") {
			break
		}
		names = append(names, resource+"/"+name)
	}
	return names
}
