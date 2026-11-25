package shell

import (
	"strconv"
	"strings"

	sp "github.com/glebenator/cvkeharness/securitypolicy"
)

// OpenSSH options that consume the rest of a short cluster or the next
// argv word. Arity determines host extraction even for refused options.
const sshValueOptions = "piloFJbBcDEeILmOPQRSWw"

func (a *analyzer) ssh(args []string, depth int) bool {
	i, safe := a.sshOptions(args, depth)
	host := ""
	if i < len(args) {
		host = args[i]
	}
	validHost := sshHost(host)
	if validHost && a.result.Host == "localhost" {
		a.result.Host = host
	}
	if i >= len(args)-1 {
		a.add(sp.SettingRemoteMutation, "interactive or unspecified SSH command", host)
		return false
	}

	remoteArgs := args[i+1:]
	before := len(a.result.Effects)
	plan := a.source(strings.Join(remoteArgs, " "), true, depth+1)
	if safe && validHost && len(remoteArgs) == 1 && plan != nil &&
		len(plan.Stages) == 1 && len(plan.Stages[0].Redirects) == 0 &&
		len(a.result.Effects) == before && depth == 0 {
		a.add(sp.SettingRemoteRead, "single allowlisted SSH read", host)
		return true
	}
	a.add(sp.SettingRemoteMutation, "SSH options or remote command require approval", host)
	return false
}

func (a *analyzer) sshOptions(args []string, depth int) (int, bool) {
	safe := true
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return i + 1, safe
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			return i, safe
		}
		for j := 1; j < len(arg); j++ {
			flag := arg[j]
			if !strings.ContainsRune(sshValueOptions, rune(flag)) {
				safe = safe && (flag == '4' || flag == '6')
				continue
			}
			value := arg[j+1:]
			if value == "" {
				i++
				if i >= len(args) {
					return i, false
				}
				value = args[i]
			}
			if flag == 'o' {
				key, value := sshConfigOption(value)
				switch key {
				case "localcommand", "proxycommand", "knownhostscommand":
					a.add(sp.SettingScriptExecution, "SSH can launch a local program", "")
					a.source(value, false, depth+1)
				}
			}
			if flag == 'E' {
				a.pathEffect(sp.SettingFileAppend, "SSH appends to a log file", value, false)
				a.pathEffect(sp.SettingFileCreate, "SSH may create a log file", value, false)
			} else if strings.ContainsRune("iFIS", rune(flag)) {
				a.inspectPath(value, false)
			}
			safe = safe && sshReadOption(flag, value)
			break
		}
	}
	return len(args), safe
}

func sshConfigOption(option string) (string, string) {
	key, value, found := strings.Cut(strings.TrimSpace(option), "=")
	if !found {
		i := strings.IndexAny(key, " \t")
		if i >= 0 {
			key, value = key[:i], key[i+1:]
		}
	}
	return strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(value)
}

func sshReadOption(flag byte, value string) bool {
	switch flag {
	case 'p':
		p, err := strconv.ParseUint(value, 10, 16)
		return err == nil && p > 0
	case 'l':
		return sshToken(value, "._-")
	case 'o':
		key, value := sshConfigOption(value)
		switch key {
		case "connecttimeout":
			seconds, err := strconv.ParseUint(value, 10, 16)
			return err == nil && seconds > 0
		case "batchmode":
			return strings.EqualFold(value, "yes")
		}
	}
	return false
}

func sshHost(host string) bool {
	if user, rest, found := strings.Cut(host, "@"); found {
		if !sshToken(user, "._-") {
			return false
		}
		host = rest
	}
	return sshToken(host, ".-:[]")
}

func sshToken(value, extra string) bool {
	if value == "" || strings.HasPrefix(value, "-") {
		return false
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune(extra, c)) {
			return false
		}
	}
	return true
}
