package recovery

import (
	"strings"
	"testing"
)

var (
	protoTarget = strings.Repeat("ab", 32)
	protoID     = strings.Repeat("0f", 16)
	protoDigest = strings.Repeat("9c", 32)
)

// validFleetCommands is one well-formed line per verb.
func validFleetCommands() []string {
	return []string{
		"cvke-fleet/1 identity",
		"cvke-fleet/1 inspect " + protoTarget + " " + protoID + " " + protoDigest,
		"cvke-fleet/1 apply " + protoTarget + " " + protoID + " " + protoDigest,
		"cvke-fleet/1 recover " + protoTarget + " " + protoID + " " + protoDigest,
		"cvke-fleet/1 prepare " + protoTarget,
		"cvke-fleet/1 diag-service " + protoTarget + " nginx.service",
		"cvke-fleet/1 diag-service " + protoTarget + " getty@tty1.service",
		"cvke-fleet/1 diag-logs " + protoTarget + " nginx.service 1",
		"cvke-fleet/1 diag-logs " + protoTarget + " nginx.service 200",
		"cvke-fleet/1 diag-fingerprint " + protoTarget + " /etc/nginx/nginx.conf",
	}
}

// hostileFleetCommands are SSH_ORIGINAL_COMMAND values the dispatcher must
// refuse: shell syntax, injection, encoding tricks, wrong arity and field
// classes.
func hostileFleetCommands() []string {
	ref := protoTarget + " " + protoID + " " + protoDigest
	return []string{
		"",
		" ",
		"cvke-fleet/1",
		"cvke-fleet/1 ",
		"cvke-fleet/2 identity",
		"CVKE-FLEET/1 identity",
		"cvke-fleet/1 identity ",
		" cvke-fleet/1 identity",
		"cvke-fleet/1  identity",
		"cvke-fleet/1\tidentity",
		"cvke-fleet/1 identity\n",
		"cvke-fleet/1 identity\nid",
		"cvke-fleet/1 identity\r",
		"cvke-fleet/1 identity\x00",
		"cvke-fleet/1 identity; id",
		"cvke-fleet/1 identity && id",
		"cvke-fleet/1 identity | sh",
		"cvke-fleet/1 identity `id`",
		"cvke-fleet/1 identity $(id)",
		"cvke-fleet/1 identity " + protoTarget,
		"cvke-fleet/1 IDENTITY",
		"cvke-fleet/1 shell",
		"cvke-fleet/1 reconcile " + ref,
		"sh -c id",
		"/bin/sh",
		"bash -i",
		"scp -t /root",
		"internal-sftp",
		"rsync --server . /",
		"cvkeharness recovery apply " + protoID + " --confirm " + protoDigest,
		"cvke-fleet/1 apply " + ref + " --force",
		"cvke-fleet/1 apply " + protoTarget + " " + protoID,
		"cvke-fleet/1 apply " + protoTarget + " " + protoID + " " + protoDigest + " " + protoDigest,
		"cvke-fleet/1 apply " + strings.ToUpper(protoTarget) + " " + protoID + " " + protoDigest,
		"cvke-fleet/1 apply " + protoTarget[:63] + " " + protoID + " " + protoDigest,
		"cvke-fleet/1 apply " + protoTarget + "0 " + protoID + " " + protoDigest,
		"cvke-fleet/1 apply " + protoTarget + " " + protoID[:31] + "g " + protoDigest,
		"cvke-fleet/1 apply " + protoTarget + " " + protoID + " " + protoDigest[:63] + "'",
		"cvke-fleet/1 apply " + protoTarget + " " + protoID + " \"" + protoDigest + "\"",
		"cvke-fleet/1 apply " + protoTarget + " " + protoID + " " + protoDigest + ";reboot",
		"cvke-fleet/1 apply " + protoTarget + " ../../" + protoID[:26] + " " + protoDigest,
		"cvke-fleet/1 apply " + protoTarget + " " + protoID + " $DIGEST",
		"cvke-fleet/1 apply " + protoTarget + " " + protoID + " " + "*",
		"cvke-fleet/1 apply " + protoTarget + " " + protoID + " " + protoDigest + "\xc2\xa0",
		"cvke-fleet/1 apply " + ref,
		"cvke-fleet/1 inspect " + protoTarget + " " + protoID + " " + protoDigest + "\x1b[2J",
		"cvke-fleet/1 recover " + ref + " " + strings.Repeat("a", FleetMaxCommand),
		strings.Repeat("cvke-fleet/1 identity ", 100),
		"cvke-fleet/1 prepare",
		"cvke-fleet/1 prepare " + protoTarget + " /tmp/plan.json",
		"cvke-fleet/1 prepare " + protoTarget + " < /etc/shadow",
		"cvke-fleet/1 diag-service " + protoTarget,
		"cvke-fleet/1 diag-service " + protoTarget + " -H",
		"cvke-fleet/1 diag-service " + protoTarget + " --host=evil",
		"cvke-fleet/1 diag-service " + protoTarget + " nginx.service;id",
		"cvke-fleet/1 diag-service " + protoTarget + " nginx.service nginx.service",
		"cvke-fleet/1 diag-service " + protoTarget + " " + strings.Repeat("a", 256),
		"cvke-fleet/1 diag-logs " + protoTarget + " nginx.service",
		"cvke-fleet/1 diag-logs " + protoTarget + " nginx.service 0",
		"cvke-fleet/1 diag-logs " + protoTarget + " nginx.service 201",
		"cvke-fleet/1 diag-logs " + protoTarget + " nginx.service 050",
		"cvke-fleet/1 diag-logs " + protoTarget + " nginx.service +5",
		"cvke-fleet/1 diag-logs " + protoTarget + " nginx.service -1",
		"cvke-fleet/1 diag-logs " + protoTarget + " nginx.service 1e2",
		"cvke-fleet/1 diag-fingerprint " + protoTarget + " etc/passwd",
		"cvke-fleet/1 diag-fingerprint " + protoTarget + " /etc/../etc/shadow",
		"cvke-fleet/1 diag-fingerprint " + protoTarget + " /etc/nginx/",
		"cvke-fleet/1 diag-fingerprint " + protoTarget + " /etc/nginx/*.conf",
		"cvke-fleet/1 diag-fingerprint " + protoTarget + " ~/x",
		"cvke-fleet/1 diag-fingerprint " + protoTarget + " /a b",
		"cvke-fleet/1 diag-fingerprint " + protoTarget + " /a\\b",
	}
}

func TestFleetCommandGrammarAcceptsExactTable(t *testing.T) {
	for _, s := range validFleetCommands() {
		c, err := ParseFleetCommand(s)
		if err != nil || c.String() != s {
			t.Fatalf("%q: %+v %v", s, c, err)
		}
	}
	c, _ := ParseFleetCommand(validFleetCommands()[2])
	if c.Verb != FleetApply || c.Target != protoTarget || c.ID != protoID || c.Digest != protoDigest {
		t.Fatalf("fields %+v", c)
	}
}

func TestFleetCommandGrammarRefusesHostileCommands(t *testing.T) {
	hostile := hostileFleetCommands()
	if len(hostile) < 30 {
		t.Fatalf("only %d hostile cases", len(hostile))
	}
	for _, s := range hostile {
		if c, err := ParseFleetCommand(s); err == nil {
			t.Errorf("accepted %q as %+v", s, c)
		}
	}
}

// Any input that parses is exactly the canonical spelling of a command
// whose every field is in its class: nothing else reaches an engine.
func FuzzFleetCommandGrammar(f *testing.F) {
	for _, s := range append(validFleetCommands(), hostileFleetCommands()...) {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		c, err := ParseFleetCommand(s)
		if err != nil {
			return
		}
		if c.String() != s || c.validate() != nil || len(s) > FleetMaxCommand {
			t.Fatalf("non-canonical or invalid command accepted: %q -> %+v", s, c)
		}
		if strings.ContainsAny(s, "\x00\t\r\n;&|`$()<>'\"\\*?[]{}~!#") || strings.Contains(s, "  ") {
			t.Fatalf("shell or control syntax accepted: %q", s)
		}
	})
}
