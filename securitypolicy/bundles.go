// Defines the default settings for each security profile.

package securitypolicy

import "strconv"

var bundleRevision = map[Profile]int{
	ProfileExtraStrict: 1,
	ProfileReasonable:  1,
	ProfileLLMAdvisor:  1,
	ProfileLessStrict:  1,
	ProfileMinimal:     2,
	ProfileAuto:        1,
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
		ProfileAuto: bundle(map[string]Decision{
			SettingReadCommands:        allow,
			SettingUnknownCommands:     ask,
			SettingScriptExecution:     ask,
			SettingFileCreate:          ask,
			SettingFileOverwrite:       ask,
			SettingFileAppend:          ask,
			SettingFileDelete:          ask,
			SettingPrivilegeEscalation: ask,
			SettingServiceChanges:      ask,
			SettingPackageChanges:      ask,
			SettingRawDeviceAccess:     deny,
			SettingNetworkAccess:       ask,
			SettingRemoteRead:          ask,
			SettingRemoteMutation:      ask,
			SettingCloudChanges:        ask,
			SettingContainerChanges:    ask,
			SettingDatabaseDestructive: ask,
			SettingScheduledChanges:    ask,
			SettingCredentialAccess:    ask,
		}, limits{true, true, 32768, 32, 120, 32768, AllowedChangesAsk}),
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
