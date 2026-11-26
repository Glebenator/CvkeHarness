package shell

import "strings"

const maxOperationTargets = 16

// ContainerStorageDeletion is a file-deletion effect on a container
// resource. The approval card uses its target as a container name.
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
			// Later operands to set-property are assignments.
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
		// The service name precedes the action. Options alone name no service.
		if len(args) >= 2 && !strings.HasPrefix(args[0], "-") && !strings.HasPrefix(args[1], "-") {
			return args[:1]
		}
	case "journalctl":
		return optionTargets(args, "-u", "--unit")
	}
	return nil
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
	// The words after -- may be an exec payload or a generated command.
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
		// A bare target for these verbs defaults to a pod name.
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
