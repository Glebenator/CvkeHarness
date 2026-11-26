package shell

import (
	"os"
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
					a.sourceDynamic(value, false, depth)
				case "match":
					// Match [!]exec "command" runs the command locally while
					// the configuration is evaluated.
					for _, command := range sshMatchExec(value) {
						a.add(sp.SettingScriptExecution, "SSH Match exec launches a local program", "")
						a.sourceDynamic(command, false, depth)
					}
				case "pkcs11provider", "securitykeyprovider":
					a.add(sp.SettingScriptExecution, "SSH loads a local library", value)
					a.inspectPath(value, false)
				}
			}
			switch {
			case flag == 'E':
				a.pathEffect(sp.SettingFileAppend, "SSH appends to a log file", value, false)
				a.pathEffect(sp.SettingFileCreate, "SSH may create a log file", value, false)
			case flag == 'I':
				a.add(sp.SettingScriptExecution, "SSH loads a local library", value)
				a.inspectPath(value, false)
			case flag == 'F' && value != "none" && value != os.DevNull:
				a.inspectPath(value, false)
				a.opaqueCode("an SSH configuration file can launch local programs")
			case strings.ContainsRune("iS", rune(flag)):
				a.inspectPath(value, false)
			}
			safe = safe && sshReadOption(flag, value)
			break
		}
	}
	return len(args), safe
}

// sshConfigOption splits a -o argument as OpenSSH does: the keyword ends at
// the first space, tab or "=", and one "=" may separate it from the value.
// An "=" inside the value (Match exec "dd of=/dev/x") belongs to the value.
func sshConfigOption(option string) (string, string) {
	s := strings.TrimSpace(option)
	i := strings.IndexAny(s, " \t=")
	if i < 0 {
		return strings.ToLower(s), ""
	}
	key, rest := s[:i], strings.TrimLeft(s[i:], " \t")
	if strings.HasPrefix(rest, "=") {
		rest = strings.TrimLeft(rest[1:], " \t")
	}
	return strings.ToLower(key), strings.TrimSpace(rest)
}

// sshMatchExec returns the commands of the exec and !exec criteria of a
// Match line, split as ssh splits configuration arguments.
func sshMatchExec(value string) []string {
	var tokens []string
	var b strings.Builder
	inToken, quoted := false, false
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case c == '\\' && i+1 < len(value):
			i++
			b.WriteByte(value[i])
			inToken = true
		case c == '"':
			quoted, inToken = !quoted, true
		case !quoted && (c == ' ' || c == '\t'):
			if inToken {
				tokens = append(tokens, b.String())
				b.Reset()
				inToken = false
			}
		default:
			b.WriteByte(c)
			inToken = true
		}
	}
	if inToken {
		tokens = append(tokens, b.String())
	}
	var out []string
	for i := 0; i+1 < len(tokens); i++ {
		if t := strings.ToLower(tokens[i]); t == "exec" || t == "!exec" {
			out = append(out, tokens[i+1])
			i++
		}
	}
	return out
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
