package securitypolicy

import "strconv"

// bundleRevision is folded into the policy hash. Bump a profile's revision
// only when its shipped defaults change meaning (for example a decision is
// loosened or tightened). That is the one case where an operator's unchanged
// config should trip the policy-change tripwire on upgrade; classifier
// changes, catalogue reordering and cosmetic edits must never bump it.
var bundleRevision = map[Profile]int{
	ProfileExtraStrict: 1,
	ProfileReasonable:  1,
	ProfileLLMAdvisor:  1,
	ProfileLessStrict:  1,
	ProfileMinimal:     2,
}

type limits struct {
	protectCritical, protectCredentials    bool
	commandBytes, segments, timeoutSeconds int
	outputBytes                            int
	allowedChanges                         string
}

const (
	allow = DecisionAllow
	ask   = DecisionAsk
	deny  = DecisionDeny
)

// bundleValues returns a fresh copy of every profile's full value set.
//
// remote.read follows commands.read (allow) in every profile except
// extra_strict, where it is ask: local reads run inside the Tier A sandbox,
// whereas a remote read runs unconfined on another host with the operator's
// SSH credentials, and extra_strict already gates all outbound network. The
// remote.read effect covers the SSH connection itself, so the classifier must
// not also emit network.outbound for it.
func bundleValues() map[Profile]map[string]string {
	reasonable := bundle(map[string]Decision{
		SettingReadCommands:        allow,
		SettingUnknownCommands:     ask,
		SettingScriptExecution:     ask,
		SettingFileCreate:          allow,
		SettingFileOverwrite:       ask,
		SettingFileAppend:          allow,
		SettingFileDelete:          ask,
		SettingPrivilegeEscalation: ask,
		SettingServiceChanges:      ask,
		SettingPackageChanges:      ask,
		SettingRawDeviceAccess:     deny,
		SettingNetworkAccess:       ask,
		SettingRemoteRead:          allow,
		SettingRemoteMutation:      ask,
		SettingCloudChanges:        ask,
		SettingContainerChanges:    ask,
		SettingDatabaseDestructive: ask,
		SettingScheduledChanges:    ask,
		SettingCredentialAccess:    deny,
	}, limits{true, true, 8192, 16, 30, 8192, AllowedChangesAsk})

	return map[Profile]map[string]string{
		ProfileExtraStrict: bundle(map[string]Decision{
			SettingReadCommands:        allow,
			SettingUnknownCommands:     deny,
			SettingScriptExecution:     deny,
			SettingFileCreate:          ask,
			SettingFileOverwrite:       deny,
			SettingFileAppend:          ask,
			SettingFileDelete:          deny,
			SettingPrivilegeEscalation: deny,
			SettingServiceChanges:      ask,
			SettingPackageChanges:      deny,
			SettingRawDeviceAccess:     deny,
			SettingNetworkAccess:       ask,
			SettingRemoteRead:          ask,
			SettingRemoteMutation:      deny,
			SettingCloudChanges:        deny,
			SettingContainerChanges:    deny,
			SettingDatabaseDestructive: deny,
			SettingScheduledChanges:    deny,
			SettingCredentialAccess:    deny,
		}, limits{true, true, 4096, 4, 15, 4096, AllowedChangesAsk}),
		ProfileReasonable: reasonable,
		// The advisor changes how a human reviews an ask, never the policy:
		// its values are exactly reasonable's.
		ProfileLLMAdvisor: copyValues(reasonable),
		ProfileLessStrict: bundle(map[string]Decision{
			SettingReadCommands:        allow,
			SettingUnknownCommands:     ask,
			SettingScriptExecution:     allow,
			SettingFileCreate:          allow,
			SettingFileOverwrite:       allow,
			SettingFileAppend:          allow,
			SettingFileDelete:          ask,
			SettingPrivilegeEscalation: ask,
			SettingServiceChanges:      ask,
			SettingPackageChanges:      allow,
			SettingRawDeviceAccess:     deny,
			SettingNetworkAccess:       allow,
			SettingRemoteRead:          allow,
			SettingRemoteMutation:      ask,
			SettingCloudChanges:        ask,
			SettingContainerChanges:    allow,
			SettingDatabaseDestructive: ask,
			SettingScheduledChanges:    allow,
			SettingCredentialAccess:    ask,
		}, limits{true, true, 16384, 24, 60, 16384, AllowedChangesAsk}),
		ProfileMinimal: bundle(map[string]Decision{
			SettingReadCommands:        allow,
			SettingUnknownCommands:     allow,
			SettingScriptExecution:     allow,
			SettingFileCreate:          allow,
			SettingFileOverwrite:       allow,
			SettingFileAppend:          allow,
			SettingFileDelete:          allow,
			SettingPrivilegeEscalation: allow,
			SettingServiceChanges:      allow,
			SettingPackageChanges:      allow,
			SettingRawDeviceAccess:     ask,
			SettingNetworkAccess:       allow,
			SettingRemoteRead:          allow,
			SettingRemoteMutation:      allow,
			SettingCloudChanges:        allow,
			SettingContainerChanges:    allow,
			SettingDatabaseDestructive: allow,
			SettingScheduledChanges:    allow,
			SettingCredentialAccess:    ask,
		}, limits{true, true, 32768, 32, 120, 32768, AllowedChangesRun}),
	}
}

func bundle(decisions map[string]Decision, l limits) map[string]string {
	out := make(map[string]string, len(decisions)+8)
	for id, decision := range decisions {
		out[id] = string(decision)
	}
	out[SettingMemoryWrite] = out[SettingFileOverwrite]
	out[SettingProtectCritical] = strconv.FormatBool(l.protectCritical)
	out[SettingProtectCredentials] = strconv.FormatBool(l.protectCredentials)
	out[SettingMaxCommandBytes] = strconv.Itoa(l.commandBytes)
	out[SettingMaxSegments] = strconv.Itoa(l.segments)
	out[SettingTimeoutSeconds] = strconv.Itoa(l.timeoutSeconds)
	out[SettingMaxOutputBytes] = strconv.Itoa(l.outputBytes)
	out[SettingAllowedChanges] = l.allowedChanges
	return out
}

func copyValues(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for key, value := range in {
		out[key] = value
	}
	return out
}
