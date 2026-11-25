package approval

import (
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
				Action:  "file_read",
				Target:  Target{Host: "localhost", Environment: "dev", Verified: true},
				Effects: []securitypolicy.Effect{{Setting: securitypolicy.SettingReadCommands}},
			},
			want: Tier0,
		},
		{
			name: "confined read with Reversible is Tier0",
			card: EffectCard{
				Action:        "service_inspect",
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
			name: "unknown reversibility mutation forces Tier2",
			card: EffectCard{
				Action:        "shell",
				Target:        Target{Host: "dev-1", Environment: "dev"},
				Effects:       []securitypolicy.Effect{{Setting: securitypolicy.SettingFileOverwrite}},
				Reversibility: ReversibilityUnknown,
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
		Action:  "file_read",
		Target:  Target{Host: "localhost", Environment: "dev"},
		Effects: []securitypolicy.Effect{{Setting: securitypolicy.SettingReadCommands}},
		Tier:    Tier1,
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

	// Out-of-range proposed tiers clamp safely without lowering below floor.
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
			name: "explicit SalientTarget sanitized",
			card: EffectCard{SalientTarget: "\x1b[31mprod-db-01\x1b[0m\nfake"},
			want: "prod-db-01 fake",
		},
		{
			name: "prefers destructive or stateful change subject",
			card: EffectCard{
				Changes: []Change{
					{Kind: ChangeFile, Subject: "/etc/app.conf", Action: "modify"},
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
			name: "falls back to action",
			card: EffectCard{Action: "compose_manage"},
			want: "compose_manage",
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
