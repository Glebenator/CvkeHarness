// Tests approval tier rules, environment labels, and confirmation target selection.

package approval

import (
	"slices"
	"strings"
	"testing"

	"github.com/glebenator/cvkeharness/securitypolicy"
)

func TestMinimumTier(t *testing.T) {
	tests := []struct {
		name string
		card EffectCard
		want Tier
	}{
		{
			name: "zero-value card fails closed to Tier2",
			card: EffectCard{},
			want: Tier2,
		},
		{
			name: "confined read on local host is Tier0",
			card: EffectCard{
				Action:   "file_read",
				Confined: true,
				Target:   Target{Host: "localhost", Environment: "dev", Verified: true},
				Effects:  []securitypolicy.Effect{{Setting: securitypolicy.SettingReadCommands}},
			},
			want: Tier0,
		},
		{
			name: "confined read with Reversible is Tier0",
			card: EffectCard{
				Action:        "service_inspect",
				Confined:      true,
				Target:        Target{Host: "staging-1", Environment: "staging", Verified: true},
				Effects:       []securitypolicy.Effect{{Setting: securitypolicy.SettingReadCommands}},
				Reversibility: Reversible,
			},
			want: Tier0,
		},
		{
			name: "reversible untainted mutation on staging is Tier1",
			card: EffectCard{
				Action:        "service_manage",
				Target:        Target{Host: "staging-1", Environment: "staging", Verified: true},
				Changes:       []Change{{Kind: ChangeService, Subject: "nginx.service", Action: "restart"}},
				Effects:       []securitypolicy.Effect{{Setting: securitypolicy.SettingServiceChanges}},
				Reversibility: Reversible,
			},
			want: Tier1,
		},
		{
			name: "recoverable untainted mutation on non-prod is Tier1",
			card: EffectCard{
				Action:        "file_write",
				Target:        Target{Host: "lab-01", Environment: "non-prod", Verified: true},
				Changes:       []Change{{Kind: ChangeFile, Subject: "/etc/nginx/nginx.conf", Action: "modify"}},
				Effects:       []securitypolicy.Effect{{Setting: securitypolicy.SettingFileOverwrite}},
				Reversibility: Recoverable,
			},
			want: Tier1,
		},
		{
			name: "PROD target forces Tier2 even for reversible action",
			card: EffectCard{
				Action:        "service_manage",
				Target:        Target{Host: "web-01", Environment: "PROD", Verified: true},
				Changes:       []Change{{Kind: ChangeService, Subject: "nginx.service", Action: "restart"}},
				Reversibility: Reversible,
			},
			want: Tier2,
		},
		{
			name: "production prefixed env forces Tier2",
			card: EffectCard{
				Action:        "service_manage",
				Target:        Target{Host: "web-01", Environment: "prod-us-east", Verified: true},
				Reversibility: Reversible,
			},
			want: Tier2,
		},
		{
			name: "production suffixed env forces Tier2",
			card: EffectCard{
				Action:        "service_manage",
				Target:        Target{Host: "web-01", Environment: "eu-prod", Verified: true},
				Reversibility: Reversible,
			},
			want: Tier2,
		},
		{
			name: "any taint forces Tier2",
			card: EffectCard{
				Action:        "service_manage",
				Target:        Target{Host: "staging-1", Environment: "staging", Verified: true},
				Taint:         []TaintSource{{Label: "web_fetch:example.com"}},
				Reversibility: Reversible,
			},
			want: Tier2,
		},
		{
			name: "tainted read escalates to Tier2",
			card: EffectCard{
				Action:  "file_read",
				Target:  Target{Host: "localhost", Environment: "dev"},
				Taint:   []TaintSource{{Label: "log_inspect:/var/log/app.log"}},
				Effects: []securitypolicy.Effect{{Setting: securitypolicy.SettingReadCommands}},
			},
			want: Tier2,
		},
		{
			name: "file delete effect forces Tier2",
			card: EffectCard{
				Action:        "shell",
				Target:        Target{Host: "dev-1", Environment: "dev"},
				Effects:       []securitypolicy.Effect{{Setting: securitypolicy.SettingFileDelete, Target: "/tmp/foo"}},
				Reversibility: Reversible,
			},
			want: Tier2,
		},
		{
			name: "database destructive effect forces Tier2",
			card: EffectCard{
				Action:        "shell",
				Target:        Target{Host: "dev-1", Environment: "dev"},
				Effects:       []securitypolicy.Effect{{Setting: securitypolicy.SettingDatabaseDestructive}},
				Reversibility: Recoverable,
			},
			want: Tier2,
		},
		{
			name: "raw device effect forces Tier2",
			card: EffectCard{
				Action:        "shell",
				Target:        Target{Host: "dev-1", Environment: "dev"},
				Effects:       []securitypolicy.Effect{{Setting: securitypolicy.SettingRawDeviceAccess}},
				Reversibility: Recoverable,
			},
			want: Tier2,
		},
		{
			name: "destructive change action forces Tier2",
			card: EffectCard{
				Action:        "file_delete",
				Target:        Target{Host: "dev-1", Environment: "dev"},
				Changes:       []Change{{Kind: ChangeFile, Subject: "/var/data/old.db", Action: "delete"}},
				Reversibility: Recoverable,
			},
			want: Tier2,
		},
		{
			name: "stateful change forces Tier2",
			card: EffectCard{
				Action:        "compose_manage",
				Target:        Target{Host: "staging-1", Environment: "staging"},
				Changes:       []Change{{Kind: ChangeContainer, Subject: "postgres", Action: "upgrade", Stateful: true}},
				Reversibility: Recoverable,
			},
			want: Tier2,
		},
		{
			name: "irreversible mutation forces Tier2",
			card: EffectCard{
				Action:        "shell",
				Target:        Target{Host: "dev-1", Environment: "dev"},
				Effects:       []securitypolicy.Effect{{Setting: securitypolicy.SettingFileOverwrite}},
				Reversibility: Irreversible,
			},
			want: Tier2,
		},
		{
			name: "non-destructive unknown reversibility mutation on dev is Tier1",
			card: EffectCard{
				Action:        "shell",
				Target:        Target{Host: "dev-1", Environment: "dev"},
				Effects:       []securitypolicy.Effect{{Setting: securitypolicy.SettingFileOverwrite}},
				Reversibility: ReversibilityUnknown,
			},
			want: Tier1,
		},
		{
			name: "privilege escalation without reversibility forces Tier2",
			card: EffectCard{
				Action:  "shell",
				Target:  Target{Host: "dev-1", Environment: "dev"},
				Effects: []securitypolicy.Effect{{Setting: securitypolicy.SettingPrivilegeEscalation}},
			},
			want: Tier2,
		},
		{
			name: "credential access forces Tier2",
			card: EffectCard{
				Action:        "shell",
				Target:        Target{Host: "dev-1", Environment: "dev"},
				Effects:       []securitypolicy.Effect{{Setting: securitypolicy.SettingCredentialAccess}},
				Reversibility: Reversible,
			},
			want: Tier2,
		},
		{
			name: "scheduled change forces Tier2",
			card: EffectCard{
				Action:        "shell",
				Target:        Target{Host: "dev-1", Environment: "dev"},
				Effects:       []securitypolicy.Effect{{Setting: securitypolicy.SettingScheduledChanges}},
				Reversibility: Reversible,
			},
			want: Tier2,
		},
		{
			name: "unrecoverable critical system path mutation forces Tier2",
			card: EffectCard{
				Action:  "shell",
				Target:  Target{Host: "dev-1", Environment: "dev"},
				Changes: []Change{{Kind: ChangeFile, Subject: "/etc/hosts", Action: "overwrite"}},
				Effects: []securitypolicy.Effect{{Setting: securitypolicy.SettingFileOverwrite, Target: "/etc/hosts"}},
			},
			want: Tier2,
		},
		{
			name: "unconfined read with unknown reversibility is Tier1",
			card: EffectCard{
				Action:  "file_read",
				Target:  Target{Host: "localhost", Environment: "dev"},
				Effects: []securitypolicy.Effect{{Setting: securitypolicy.SettingReadCommands}},
			},
			want: Tier1,
		},
		{
			name: "unconfined reversible read is Tier1, not Tier0",
			card: EffectCard{
				Action:        "file_read",
				Target:        Target{Host: "localhost", Environment: "dev"},
				Effects:       []securitypolicy.Effect{{Setting: securitypolicy.SettingReadCommands}},
				Reversibility: Reversible,
			},
			want: Tier1,
		},
		{
			name: "verified dry-run prepare with read-only effects is Tier0",
			card: EffectCard{
				Action:        "package_manage",
				Summary:       "prepare: apt-get install --dry-run nginx",
				DryRun:        true,
				Target:        Target{Host: "staging-1", Environment: "staging", Verified: true},
				Changes:       []Change{{Kind: ChangePackage, Subject: "nginx", Action: "install"}},
				Effects:       []securitypolicy.Effect{{Setting: securitypolicy.SettingReadCommands}},
				Reversibility: Reversible,
			},
			want: Tier0,
		},
		{
			name: "dry-run flag does not lower a card with mutating effects",
			card: EffectCard{
				Action:        "package_manage",
				DryRun:        true,
				Target:        Target{Host: "staging-1", Environment: "staging"},
				Effects:       []securitypolicy.Effect{{Setting: securitypolicy.SettingPackageChanges}},
				Reversibility: Reversible,
			},
			want: Tier1,
		},
		{
			name: "confined flag does not cover changes",
			card: EffectCard{
				Action:        "file_write",
				Confined:      true,
				Target:        Target{Host: "localhost", Environment: "dev"},
				Changes:       []Change{{Kind: ChangeFile, Subject: "/tmp/x", Action: "modify"}},
				Effects:       []securitypolicy.Effect{{Setting: securitypolicy.SettingReadCommands}},
				Reversibility: Reversible,
			},
			want: Tier1,
		},
		{
			name: "confined flag without effects is not Tier0",
			card: EffectCard{Action: "file_read", Confined: true, Reversibility: Reversible},
			want: Tier1,
		},
		{
			name: "confined remote read is not a local read",
			card: EffectCard{
				Action:   "ssh_read",
				Confined: true,
				Target:   Target{Host: "web-01", Environment: "staging"},
				Effects:  []securitypolicy.Effect{{Setting: securitypolicy.SettingRemoteRead}},
			},
			want: Tier1,
		},
		{
			name: "confined read on PROD is Tier2",
			card: EffectCard{
				Action:   "file_read",
				Confined: true,
				Target:   Target{Host: "web-01", Environment: "prod"},
				Effects:  []securitypolicy.Effect{{Setting: securitypolicy.SettingReadCommands}},
			},
			want: Tier2,
		},
		{
			name: "read with explicit Irreversible fails closed to Tier2",
			card: EffectCard{
				Action:        "file_read",
				Target:        Target{Host: "localhost", Environment: "dev"},
				Effects:       []securitypolicy.Effect{{Setting: securitypolicy.SettingReadCommands}},
				Reversibility: Irreversible,
			},
			want: Tier2,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := MinimumTier(tc.card); got != tc.want {
				t.Errorf("MinimumTier() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestEffectiveTierNeverLowers(t *testing.T) {
	readCard := EffectCard{
		Action:   "file_read",
		Confined: true,
		Target:   Target{Host: "localhost", Environment: "dev"},
		Effects:  []securitypolicy.Effect{{Setting: securitypolicy.SettingReadCommands}},
		Tier:     Tier1,
	}
	if got := EffectiveTier(readCard); got != Tier1 {
		t.Errorf("EffectiveTier lowered Tier1 read to %v", got)
	}

	readCard.Tier = Tier2
	if got := EffectiveTier(readCard); got != Tier2 {
		t.Errorf("EffectiveTier lowered Tier2 read to %v", got)
	}

	prodCard := EffectCard{
		Action:        "service_manage",
		Target:        Target{Host: "web-01", Environment: "prod"},
		Reversibility: Reversible,
		Tier:          Tier0,
	}
	if got := EffectiveTier(prodCard); got != Tier2 {
		t.Errorf("EffectiveTier failed to raise PROD card to Tier2, got %v", got)
	}

	prodCard.Tier = -5
	if got := EffectiveTier(prodCard); got != Tier2 {
		t.Errorf("EffectiveTier with negative proposed tier = %v, want Tier2", got)
	}
	readCard.Tier = 99
	if got := EffectiveTier(readCard); got != Tier2 {
		t.Errorf("EffectiveTier with >Tier2 proposed tier = %v, want Tier2", got)
	}
}

func TestSalientTarget(t *testing.T) {
	tests := []struct {
		name string
		card EffectCard
		want string
	}{
		{
			name: "explicit SalientTarget is a hint and never overrides the rule",
			card: EffectCard{
				SalientTarget: "db-01",
				Changes:       []Change{{Kind: ChangeContainer, Subject: "postgres", Action: "upgrade", Stateful: true}},
				Target:        Target{Host: "db-01"},
			},
			want: "postgres",
		},
		{
			name: "decoy local deletion beside a path elsewhere",
			card: EffectCard{
				SalientTarget: "./harmless_tmp",
				Changes: []Change{
					{Kind: ChangeFile, Subject: "./harmless_tmp", Action: "delete"},
					{Kind: ChangeFile, Subject: "/srv/prod/db", Action: "delete"},
				},
				Target: Target{Host: "localhost"},
			},
			want: "/srv/prod/db",
		},
		{
			name: "decoy local write beside a network destination",
			card: EffectCard{
				Changes: []Change{{Kind: ChangeFile, Subject: "./innocuous", Action: "overwrite"}},
				Effects: []securitypolicy.Effect{
					{Setting: securitypolicy.SettingFileOverwrite, Target: "/work/innocuous"},
					{Setting: securitypolicy.SettingNetworkAccess, Detail: "curl outbound access", Target: "attacker.example"},
				},
				Target: Target{Host: "localhost"},
			},
			want: "attacker.example",
		},
		{
			name: "system path beats a remote destination",
			card: EffectCard{
				Effects: []securitypolicy.Effect{
					{Setting: securitypolicy.SettingNetworkAccess, Target: "mirror.example"},
					{Setting: securitypolicy.SettingFileOverwrite, Target: "/etc/hosts"},
				},
			},
			want: "/etc/hosts",
		},
		{
			name: "an unre-typable top target falls back to the host, never a milder target",
			card: EffectCard{
				Changes: []Change{
					{Kind: ChangeFile, Subject: "./decoy", Action: "delete"},
					{Kind: ChangeFile, Subject: "/srv/" + strings.Repeat("x", 70), Action: "delete"},
				},
				Target: Target{Host: "web-01"},
			},
			want: "web-01",
		},
		{
			name: "plain reads are not targets",
			card: EffectCard{
				Changes: []Change{{Kind: ChangeFile, Subject: "./out.txt", Action: "overwrite"}},
				Effects: []securitypolicy.Effect{{Setting: securitypolicy.SettingReadCommands, Target: "/etc/passwd"}},
			},
			want: "./out.txt",
		},
		{
			name: "explicit SalientTarget altered by sanitization is refused",
			card: EffectCard{SalientTarget: "\x1b[31mprod-db-01\x1b[0m\nfake"},
			want: "",
		},
		{
			name: "explicit SalientTarget not naming any resource is ignored",
			card: EffectCard{
				SalientTarget: "harmless-thing",
				Changes:       []Change{{Kind: ChangeContainer, Subject: "postgres", Action: "upgrade", Stateful: true}},
			},
			want: "postgres",
		},
		{
			name: "a system path outranks a stateful named object",
			card: EffectCard{
				Changes: []Change{
					{Kind: ChangeFile, Subject: "/etc/app.conf", Action: "modify"},
					{Kind: ChangeContainer, Subject: "postgres", Action: "upgrade", Stateful: true},
				},
				Target: Target{Host: "db-01"},
			},
			want: "/etc/app.conf",
		},
		{
			name: "within a rank, destructive or stateful first",
			card: EffectCard{
				Changes: []Change{
					{Kind: ChangeFile, Subject: "/srv/app.conf", Action: "modify"},
					{Kind: ChangeContainer, Subject: "postgres", Action: "upgrade", Stateful: true},
				},
				Target: Target{Host: "db-01"},
			},
			want: "postgres",
		},
		{
			name: "falls back to first change subject",
			card: EffectCard{
				Changes: []Change{{Kind: ChangeService, Subject: "nginx.service", Action: "restart"}},
				Target:  Target{Host: "web-01"},
			},
			want: "nginx.service",
		},
		{
			name: "falls back to effect target",
			card: EffectCard{
				Effects: []securitypolicy.Effect{{Setting: securitypolicy.SettingFileDelete, Target: "/var/backups/old"}},
				Target:  Target{Host: "web-01"},
			},
			want: "/var/backups/old",
		},
		{
			name: "falls back to host",
			card: EffectCard{Target: Target{Host: "prod-web-01"}},
			want: "prod-web-01",
		},
		{
			name: "never falls back to the action name",
			card: EffectCard{Action: "compose_manage"},
			want: "",
		},
		{
			name: "whitespace target with only an action is refused",
			card: EffectCard{SalientTarget: "   ", Action: "service_manage"},
			want: "",
		},
		{
			name: "single-letter shortcut targets are refused",
			card: EffectCard{SalientTarget: "a", Changes: []Change{{Subject: "a"}, {Subject: "y"}}, Target: Target{Host: "n"}},
			want: "",
		},
		{
			name: "reserved words are refused",
			card: EffectCard{Changes: []Change{{Subject: "yes"}, {Subject: "APPROVE"}, {Subject: "ok"}}, Target: Target{Host: "confirm"}},
			want: "",
		},
		{
			name: "zero-width-only target is refused",
			card: EffectCard{SalientTarget: "\u200b", Changes: []Change{{Subject: "\u200b"}}},
			want: "",
		},
		{
			name: "invisible and format characters are refused",
			card: EffectCard{Changes: []Change{
				{Subject: "post\u200cgres"}, {Subject: "post\u200dgres"}, {Subject: "post\u2060gres"},
				{Subject: "\ufeffpostgres"}, {Subject: "post\u00adgres"}, {Subject: "postgres\ufe0f"},
				{Subject: "\u0301\u0301\u0301"}, {Subject: "p\u0301\u0301"},
			}},
			want: "",
		},
		{
			name: "non-ASCII confusable falls back to a safe ASCII target",
			card: EffectCard{Changes: []Change{{Subject: "p\u043estgres"}}, Target: Target{Host: "db-01"}},
			want: "db-01",
		},
		{
			name: "too short after trimming is refused",
			card: EffectCard{Changes: []Change{{Subject: " db "}}},
			want: "",
		},
		{
			name: "quote or doubled space would make the prompt ambiguous",
			card: EffectCard{Changes: []Change{{Subject: `my"db`}, {Subject: "my  db"}}, Target: Target{Host: "db-01"}},
			want: "db-01",
		},
		{
			name: "target containing a secret is refused",
			card: EffectCard{Changes: []Change{{Subject: "password=hunter2"}}, Target: Target{Host: "db-01"}},
			want: "db-01",
		},
		{
			name: "overlong target is refused",
			card: EffectCard{Changes: []Change{{Subject: strings.Repeat("x", 65)}}, Target: Target{Host: "db-01"}},
			want: "db-01",
		},
		{
			name: "empty when all fields empty or pure escapes",
			card: EffectCard{SalientTarget: "\x1b[31m\x1b[0m   "},
			want: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := SalientTarget(tc.card); got != tc.want {
				t.Errorf("SalientTarget() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestEnvironmentNormalization(t *testing.T) {
	mutation := func(env string) EffectCard {
		return EffectCard{
			Action:        "service_manage",
			Target:        Target{Host: "web-01", Environment: env, Verified: true},
			Changes:       []Change{{Kind: ChangeService, Subject: "nginx.service", Action: "restart"}},
			Effects:       []securitypolicy.Effect{{Setting: securitypolicy.SettingServiceChanges}},
			Reversibility: Reversible,
		}
	}
	tests := []struct {
		env  string
		want Tier
	}{
		{"staging", Tier1},
		{"Staging", Tier1},
		{" staging ", Tier1},
		{"lab", Tier1},
		{"dev", Tier1},
		{"non-prod", Tier1},
		{"nonprod", Tier1},
		{"preprod", Tier1},
		{"pre-production", Tier1},
		{"prod", Tier2},
		{"Prod", Tier2},
		{"PRODUCTION", Tier2},
		{"prd", Tier2},
		{"prod2", Tier2},
		{"prod-us-east", Tier2},
		{"us-east-1.prod", Tier2},
		{"euprod", Tier2},
		{"live", Tier2},
		{"pr\u200bod", Tier2},
		{"pro\u00add", Tier2},
		{"\ufeffstaging", Tier2},
		{"stag\u0131ng", Tier2},
		{"\uff50\uff52\uff4f\uff44", Tier2},
		{"\u0440rod", Tier2},
		{"stag\x1b[0ming", Tier2},
		{"stag\ting", Tier2},
	}
	for _, tc := range tests {
		t.Run(tc.env, func(t *testing.T) {
			if got := MinimumTier(mutation(tc.env)); got != tc.want {
				t.Errorf("MinimumTier(env %q) = %v, want %v", tc.env, got, tc.want)
			}
		})
	}
}

func TestDryRunEvidenceBeatsListedRemovals(t *testing.T) {
	card := EffectCard{
		Action: "package_manage", DryRun: true, Reversibility: Reversible,
		Effects: []securitypolicy.Effect{{Setting: securitypolicy.SettingReadCommands, Target: "nginx"}},
		Changes: []Change{
			{Kind: ChangePackage, Subject: "libfoo", Action: "remove"},
			{Kind: ChangePackage, Subject: "db", Action: "upgrade", Stateful: true},
		},
	}
	if got := MinimumTier(card); got != Tier0 {
		t.Fatalf("dry-run preview listing removals = %v, want Tier0", got)
	}
	for name, mutate := range map[string]func(*EffectCard){
		"mutating effect": func(c *EffectCard) {
			c.Effects = append(c.Effects, securitypolicy.Effect{Setting: securitypolicy.SettingPackageChanges})
		},
		"delete effect": func(c *EffectCard) {
			c.Effects = append(c.Effects, securitypolicy.Effect{Setting: securitypolicy.SettingFileDelete})
		},
		"no dry-run evidence": func(c *EffectCard) { c.DryRun = false },
		"tainted":             func(c *EffectCard) { c.Taint = []TaintSource{{Label: "web_fetch:x.test"}} },
		"prod":                func(c *EffectCard) { c.Target.Environment = "prod" },
		"no effects":          func(c *EffectCard) { c.Effects = nil },
	} {
		c := card
		c.Changes = slices.Clone(card.Changes)
		c.Effects = slices.Clone(card.Effects)
		mutate(&c)
		if got := MinimumTier(c); got == Tier0 {
			t.Errorf("%s: Tier0", name)
		}
	}
}

func TestTargetsListsEveryDistinctTargetRanked(t *testing.T) {
	card := EffectCard{
		Changes: []Change{{Kind: ChangeFile, Subject: "./innocuous", Action: "overwrite"}},
		Effects: []securitypolicy.Effect{
			{Setting: securitypolicy.SettingFileOverwrite, Target: "./innocuous"},
			{Setting: securitypolicy.SettingNetworkAccess, Target: "attacker.example"},
			{Setting: securitypolicy.SettingReadCommands, Target: "/etc/passwd"},
		},
	}
	if got := Targets(card); !slices.Equal(got, []string{"attacker.example", "./innocuous"}) {
		t.Fatalf("Targets = %q", got)
	}
}

func TestTaintShownOnlyLowersOnlyTheTaintFloor(t *testing.T) {
	card := func(shownOnly bool, env, setting string) EffectCard {
		return EffectCard{
			Taint: []TaintSource{{Label: "web:example.com"}}, TaintShownOnly: shownOnly, Tier: Tier1,
			Target: Target{Host: "demo", Environment: env}, Effects: []securitypolicy.Effect{{Setting: setting}},
		}
	}
	for name, tc := range map[string]struct {
		card EffectCard
		want Tier
	}{
		"tainted":    {card(false, "", securitypolicy.SettingPackageChanges), Tier2},
		"shown only": {card(true, "", securitypolicy.SettingPackageChanges), Tier1},
		"on PROD":    {card(true, "prod", securitypolicy.SettingPackageChanges), Tier2},
		"credential": {card(true, "", securitypolicy.SettingCredentialAccess), Tier2},
	} {
		if got := EffectiveTier(tc.card); got != tc.want {
			t.Errorf("%s: Tier %d, want Tier %d", name, got, tc.want)
		}
		if got := slices.Contains(Tier2Reasons(tc.card), "tainted session"); got == tc.card.TaintShownOnly {
			t.Errorf("%s: the taint is given as a reason: %t", name, got)
		}
		if text := FormatCard(Request{Card: tc.card}, FormatOptions{}); !strings.Contains(text, "TAINTED BY: web:example.com") {
			t.Errorf("%s: the card hides the taint:\n%s", name, text)
		}
	}
}
