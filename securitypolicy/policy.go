// Package securitypolicy resolves a named security profile plus operator
// overrides and allow/deny lists into one immutable EffectivePolicy, and
// evaluates classified effects against it with the lattice deny > ask > allow.
//
// The package is pure: it performs no I/O and never prints.
package securitypolicy

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// SchemaVersion is the supported Selection schema version.
const SchemaVersion = 2

// Profile names a shipped bundle of setting values.
type Profile string

const (
	ProfileExtraStrict Profile = "extra_strict"
	ProfileReasonable  Profile = "reasonable"
	// ProfileLLMAdvisor has exactly reasonable's values; additionally the
	// Fast/Advisor model writes plain-language advice on ask cards. The
	// advice is untrusted and can never change a decision.
	ProfileLLMAdvisor Profile = "llm_advisor"
	ProfileLessStrict Profile = "less_strict"
	ProfileMinimal    Profile = "minimal"
)

// Decision is the lattice value of a decision setting.
type Decision string

const (
	DecisionAllow Decision = "allow"
	DecisionAsk   Decision = "ask"
	DecisionDeny  Decision = "deny"
)

// rank orders the lattice; anything that is not a known decision ranks as
// deny so a corrupt value can only ever fail closed.
func (d Decision) rank() int {
	switch d {
	case DecisionAllow:
		return 0
	case DecisionAsk:
		return 1
	default:
		return 2
	}
}

// Valid reports whether d is one of allow, ask or deny.
func (d Decision) Valid() bool {
	return d == DecisionAllow || d == DecisionAsk || d == DecisionDeny
}

const (
	SettingReadCommands        = "commands.read"
	SettingUnknownCommands     = "commands.unknown"
	SettingScriptExecution     = "commands.scripts"
	SettingFileCreate          = "filesystem.create"
	SettingFileOverwrite       = "filesystem.overwrite"
	SettingFileAppend          = "filesystem.append"
	SettingFileDelete          = "filesystem.delete"
	SettingPrivilegeEscalation = "system.privilege_escalation"
	SettingServiceChanges      = "system.service_changes"
	SettingPackageChanges      = "system.package_changes"
	SettingRawDeviceAccess     = "system.raw_devices"
	SettingNetworkAccess       = "network.outbound"
	SettingRemoteRead          = "remote.read"
	SettingRemoteMutation      = "remote.mutations"
	SettingCloudChanges        = "remote.cloud_changes"
	SettingContainerChanges    = "remote.container_changes"
	SettingDatabaseDestructive = "remote.database_destructive"
	SettingScheduledChanges    = "autonomy.scheduled_changes"
	SettingCredentialAccess    = "data.credential_access"
	SettingMemoryWrite         = "memory.write"
	SettingProtectCritical     = "filesystem.protect_critical_paths"
	SettingProtectCredentials  = "filesystem.protect_credential_paths"
	SettingMaxCommandBytes     = "limits.command_bytes"
	SettingMaxSegments         = "limits.command_segments"
	SettingTimeoutSeconds      = "limits.timeout_seconds"
	SettingMaxOutputBytes      = "limits.output_bytes"
	SettingAllowedChanges      = "approval.allowed_changes"
)

const (
	AllowedChangesAsk = "ask"
	AllowedChangesRun = "run"
)

// ValueKind is the type of a setting's value.
type ValueKind string

const (
	KindDecision ValueKind = "decision"
	KindBool     ValueKind = "bool"
	KindInt      ValueKind = "int"
	KindChoice   ValueKind = "choice"
)

// Setting describes one policy setting.
type Setting struct {
	ID          string
	Category    string
	Label       string
	Description string
	Kind        ValueKind
	Min         int
	Max         int
}

var settings = []Setting{
	{SettingReadCommands, "Commands", "Read-only commands", "Known diagnostics and inspection commands", KindDecision, 0, 0},
	{SettingUnknownCommands, "Commands", "Unknown commands", "Commands whose effects cannot be classified", KindDecision, 0, 0},
	{SettingScriptExecution, "Commands", "Script interpreters", "Shell, Python, Node, Ruby, and Perl script execution", KindDecision, 0, 0},
	{SettingFileCreate, "Filesystem", "Create files", "Create a path that does not already exist", KindDecision, 0, 0},
	{SettingFileOverwrite, "Filesystem", "Overwrite files", "Replace or truncate an existing path", KindDecision, 0, 0},
	{SettingFileAppend, "Filesystem", "Append to files", "Append data to an existing or new path", KindDecision, 0, 0},
	{SettingFileDelete, "Filesystem", "Delete files", "Remove files, directories, or repository content", KindDecision, 0, 0},
	{SettingProtectCritical, "Filesystem", "Protect critical paths", "Escalate writes or deletes targeting roots, system areas, repositories, or backups", KindBool, 0, 0},
	{SettingProtectCredentials, "Filesystem", "Protect credential paths", "Escalate access to known keys, tokens, histories, and credential stores", KindBool, 0, 0},
	{SettingPrivilegeEscalation, "System", "Privilege escalation", "sudo, su, doas, permission, and ownership changes", KindDecision, 0, 0},
	{SettingServiceChanges, "System", "Service changes", "Start, stop, restart, enable, or disable services", KindDecision, 0, 0},
	{SettingPackageChanges, "System", "Package changes", "Install, remove, upgrade, or publish packages", KindDecision, 0, 0},
	{SettingRawDeviceAccess, "System", "Raw device access", "Format, wipe, mount, or write block devices", KindDecision, 0, 0},
	{SettingNetworkAccess, "Network and remote", "Outbound network", "Network probes and downloads", KindDecision, 0, 0},
	{SettingRemoteRead, "Network and remote", "Remote reads", "One allowlisted read-only command over SSH, including the connection itself", KindDecision, 0, 0},
	{SettingRemoteMutation, "Network and remote", "Remote mutations", "Any other command run on a remote system", KindDecision, 0, 0},
	{SettingCloudChanges, "Network and remote", "Cloud changes", "AWS, Azure, GCP, Terraform, and Kubernetes resource changes", KindDecision, 0, 0},
	{SettingContainerChanges, "Network and remote", "Container changes", "Docker, Podman, and Kubernetes workload mutations", KindDecision, 0, 0},
	{SettingDatabaseDestructive, "Network and remote", "Destructive database", "DROP, TRUNCATE, and unbounded DELETE operations", KindDecision, 0, 0},
	{SettingScheduledChanges, "Autonomy", "Scheduled changes", "Cron, at, timers, and durable background-job mutations", KindDecision, 0, 0},
	{SettingCredentialAccess, "Data", "Credential access", "Read or expose secret-bearing files, environment, or process data", KindDecision, 0, 0},
	{SettingMemoryWrite, "Data", "Record operational memory", "Write target-scoped reference data", KindDecision, 0, 0},
	{SettingMaxCommandBytes, "Limits", "Command bytes", "Maximum UTF-8 command size before execution", KindInt, 256, 65536},
	{SettingMaxSegments, "Limits", "Command segments", "Maximum commands in one chained shell action", KindInt, 1, 64},
	{SettingTimeoutSeconds, "Limits", "Command timeout", "Maximum wall-clock seconds for one shell action", KindInt, 1, 3600},
	{SettingMaxOutputBytes, "Limits", "Captured output", "Maximum combined stdout and stderr retained or emitted", KindInt, 512, 1048576},
	{SettingAllowedChanges, "Approval", "Allowed changes", "ask: a change the policy allows still needs single-use approval; run: it runs without one (floors still ask)", KindChoice, 0, 0},
}

var settingChoices = map[string][]string{
	SettingAllowedChanges: {AllowedChangesAsk, AllowedChangesRun},
}

func (s Setting) Choices() []string { return slices.Clone(settingChoices[s.ID]) }

// List IDs name operator allow/deny lists. Entries are set-valued: order and
// duplicates are not significant. A deny entry always beats an allow entry
// in the consuming tool.
const (
	ListServiceAllow          = "services.allow"
	ListServiceDeny           = "services.deny"
	ListComposePrivileged     = "compose.allow_privileged"
	ListComposeHostNamespaces = "compose.allow_host_namespaces"
	ListComposeCapAdd         = "compose.allow_cap_add"
	ListComposeHostMounts     = "compose.allow_host_mounts"
	ListComposeDevices        = "compose.allow_devices"
	ListComposeProjectRoots   = "compose.allow_project_roots"
)

// ListSpec describes one operator list.
type ListSpec struct {
	ID          string
	Label       string
	Description string
}

var lists = []ListSpec{
	{ListServiceAllow, "Allowed units", "Service units service_manage may act on (glob patterns)"},
	{ListServiceDeny, "Denied units", "Service units service_manage must never act on (glob patterns)"},
	{ListComposePrivileged, "Privileged services", "Exact Compose services allowed to disable container confinement"},
	{ListComposeHostNamespaces, "Host namespaces", "Exact Compose services allowed to use host namespaces"},
	{ListComposeCapAdd, "Container capabilities", "Exact Linux capability names allowed in Compose cap_add"},
	{ListComposeHostMounts, "Container host mounts", "Exact critical host paths allowed as Compose mount sources"},
	{ListComposeDevices, "Container devices", "Exact host devices allowed in Compose devices"},
	{ListComposeProjectRoots, "Container project roots", "Exact Compose project directories (for example under /opt or /var) whose project may bind-mount its own subdirectories"},
}

const (
	maxListEntries   = 256
	maxListEntryByte = 256
)

// Catalog returns a copy of every setting, in display order.
func Catalog() []Setting { return slices.Clone(settings) }

// Lists returns a copy of every operator list spec, in display order.
func Lists() []ListSpec { return slices.Clone(lists) }

// SettingByID looks up a setting.
func SettingByID(id string) (Setting, bool) {
	for _, setting := range settings {
		if setting.ID == id {
			return setting, true
		}
	}
	return Setting{}, false
}

func listByID(id string) bool {
	for _, spec := range lists {
		if spec.ID == id {
			return true
		}
	}
	return false
}

// Bundle is a shipped profile.
type Bundle struct {
	ID          Profile
	Label       string
	Description string
	Values      map[string]string
}

var profileOrder = []Profile{ProfileExtraStrict, ProfileReasonable, ProfileLLMAdvisor, ProfileLessStrict, ProfileMinimal}

var profileLabels = map[Profile][2]string{
	ProfileExtraStrict: {"Extra strict", "Known local reads run; opaque and destructive actions are denied"},
	ProfileReasonable:  {"Reasonable", "Reads run; every change needs single-use approval; credentials and raw devices stay blocked"},
	ProfileLLMAdvisor:  {"LLM advisor", "Reasonable policy plus plain-language advice on each approval; you decide"},
	ProfileLessStrict:  {"Less strict", "Reads run; every change needs single-use approval; credential access can be approved instead of being blocked; larger limits"},
	ProfileMinimal:     {"Minimal", "For disposable machines and labs: changes the policy allows run without asking (floors still ask); nothing is blocked outright (raw devices and credentials can be approved); largest limits"},
}

// Profiles returns every selectable profile, strictest first.
func Profiles() []Bundle {
	out := make([]Bundle, 0, len(profileOrder))
	for _, id := range profileOrder {
		bundle, _ := BundleFor(id)
		out = append(out, bundle)
	}
	return out
}

// BundleFor returns a copy of a profile's bundle.
func BundleFor(profile Profile) (Bundle, bool) {
	values, ok := bundleValues()[profile]
	if !ok {
		return Bundle{}, false
	}
	labels := profileLabels[profile]
	return Bundle{ID: profile, Label: labels[0], Description: labels[1], Values: values}, true
}

// Selection is the durable operator choice. Version must be SchemaVersion.
// Overrides contain only values
// that differ from (or intentionally restate, to pin against future default
// changes) the selected profile.
type Selection struct {
	Version   int                 `yaml:"version" json:"version"`
	Profile   Profile             `yaml:"profile" json:"profile"`
	Overrides map[string]string   `yaml:"overrides,omitempty" json:"overrides,omitempty"`
	Lists     map[string][]string `yaml:"lists,omitempty" json:"lists,omitempty"`
}

// DefaultSelection is the reasonable profile with no overrides.
func DefaultSelection() *Selection {
	return &Selection{Version: SchemaVersion, Profile: ProfileReasonable}
}

// Clone deep-copies s.
func (s *Selection) Clone() *Selection {
	if s == nil {
		return nil
	}
	out := *s
	if s.Overrides != nil {
		out.Overrides = copyValues(s.Overrides)
	}
	if s.Lists != nil {
		out.Lists = make(map[string][]string, len(s.Lists))
		for id, entries := range s.Lists {
			out.Lists[id] = slices.Clone(entries)
		}
	}
	return &out
}

// Normalize canonicalises s in place: default profile, lower-cased trimmed
// override values, and trimmed, de-duplicated, sorted list entries with
// empty lists dropped.
func (s *Selection) Normalize() {
	if s.Profile == "" {
		s.Profile = ProfileReasonable
	}
	s.Profile = Profile(strings.ToLower(strings.TrimSpace(string(s.Profile))))
	for key, value := range s.Overrides {
		s.Overrides[key] = strings.ToLower(strings.TrimSpace(value))
	}
	for id, entries := range s.Lists {
		cleaned := make([]string, 0, len(entries))
		for _, entry := range entries {
			if entry = strings.TrimSpace(entry); entry != "" {
				cleaned = append(cleaned, entry)
			}
		}
		slices.Sort(cleaned)
		cleaned = slices.Compact(cleaned)
		if len(cleaned) == 0 {
			delete(s.Lists, id)
			continue
		}
		s.Lists[id] = cleaned
	}
}

// Validate checks s against the current schema. Unknown profiles, setting
// IDs, list IDs and out-of-range values are errors (fail closed).
func (s *Selection) Validate() error {
	if s == nil {
		return fmt.Errorf("security selection is required")
	}
	if s.Version != SchemaVersion {
		return fmt.Errorf("unsupported security schema version %d (expected %d)", s.Version, SchemaVersion)
	}
	if _, ok := BundleFor(s.Profile); !ok {
		return fmt.Errorf("unknown security profile %q", s.Profile)
	}
	for id, value := range s.Overrides {
		setting, ok := SettingByID(id)
		if !ok {
			return unknownSetting(id)
		}
		if err := validateValue(setting, value); err != nil {
			return fmt.Errorf("security setting %s: %w", id, err)
		}
	}
	for id, entries := range s.Lists {
		if !listByID(id) {
			return fmt.Errorf("unknown security list %q", id)
		}
		if len(entries) > maxListEntries {
			return fmt.Errorf("security list %s: more than %d entries", id, maxListEntries)
		}
		for _, entry := range entries {
			if err := validateListEntry(entry); err != nil {
				return fmt.Errorf("security list %s: %w", id, err)
			}
		}
	}
	return nil
}

func unknownSetting(id string) error {
	if id == "approval.reuse_this_session" {
		return fmt.Errorf("unknown security setting %q (removed because every approval is single-use)", id)
	}
	return fmt.Errorf("unknown security setting %q", id)
}

// SetOverride validates and records one override.
func (s *Selection) SetOverride(id, value string) error {
	setting, ok := SettingByID(id)
	if !ok {
		return unknownSetting(id)
	}
	value = strings.ToLower(strings.TrimSpace(value))
	if err := validateValue(setting, value); err != nil {
		return err
	}
	if s.Overrides == nil {
		s.Overrides = make(map[string]string)
	}
	s.Overrides[id] = value
	return nil
}

// ApplyProfile switches profile and clears all overrides. Lists are operator
// inventory rather than profile tuning, so they are kept.
func (s *Selection) ApplyProfile(profile Profile) error {
	if _, ok := BundleFor(profile); !ok {
		return fmt.Errorf("unknown security profile %q", profile)
	}
	s.Profile = profile
	s.Overrides = nil
	return nil
}

// Origin says where an effective value came from.
type Origin string

const (
	OriginProfile  Origin = "profile"
	OriginOverride Origin = "override"
)

// EffectivePolicy is a fully resolved, immutable snapshot used by one
// runtime. Its maps are unexported so holders cannot mutate a shared policy;
// use the accessors. The zero value resolves nothing and every evaluation
// against it fails closed (deny).
type EffectivePolicy struct {
	// Profile is the selected profile.
	Profile Profile
	// Hash is the config-scoped policy_hash (64 hex chars) that grants and
	// pinned jobs bind to. It changes on any operator policy change and is
	// independent of classifier code and catalogue order; see policyHash.
	Hash string

	values         map[string]string
	origins        map[string]Origin
	lists          map[string][]string
	untrustedRoots []string
}

// Resolve normalizes and validates a selection and returns the effective
// policy without modifying the input. Nil selects the default policy.
func Resolve(selection *Selection) (EffectivePolicy, error) {
	if selection == nil {
		selection = DefaultSelection()
	}
	selection = selection.Clone()
	// Check list shape before Normalize, which drops blank entries and empty
	// lists: a typo'd list ID or blank entry must fail, not vanish.
	if err := validateRawLists(selection.Lists); err != nil {
		return EffectivePolicy{}, err
	}
	selection.Normalize()
	if err := selection.Validate(); err != nil {
		return EffectivePolicy{}, err
	}
	bundle, _ := BundleFor(selection.Profile)
	effective := EffectivePolicy{
		Profile: selection.Profile,
		values:  bundle.Values,
		origins: make(map[string]Origin, len(bundle.Values)),
		lists:   selection.Lists,
	}
	for key := range bundle.Values {
		effective.origins[key] = OriginProfile
	}
	for key, value := range selection.Overrides {
		effective.values[key] = value
		effective.origins[key] = OriginOverride
	}
	if _, set := selection.Overrides[SettingMemoryWrite]; !set {
		effective.values[SettingMemoryWrite] = effective.values[SettingFileOverwrite]
		effective.origins[SettingMemoryWrite] = effective.origins[SettingFileOverwrite]
	}
	effective.Hash = policyHash(selection)
	return effective, nil
}

// Value returns a setting's raw value, or "" if unknown.
func (p EffectivePolicy) Value(id string) string { return p.values[id] }

// Origin returns where a setting's value came from, or "" if unknown.
func (p EffectivePolicy) Origin(id string) Origin { return p.origins[id] }

// Decision returns a decision setting's value. Unknown settings and
// non-decision values return DecisionDeny (fail closed).
func (p EffectivePolicy) Decision(id string) Decision {
	setting, ok := SettingByID(id)
	if !ok || setting.Kind != KindDecision {
		return DecisionDeny
	}
	if decision := Decision(p.values[id]); decision.Valid() {
		return decision
	}
	return DecisionDeny
}

// Bool returns a bool setting's value (false if unset or invalid).
func (p EffectivePolicy) Bool(id string) bool {
	value, _ := strconv.ParseBool(p.values[id])
	return value
}

// Int returns an int setting's value (0 if unset or invalid).
func (p EffectivePolicy) Int(id string) int {
	value, _ := strconv.Atoi(p.values[id])
	return value
}

// List returns a copy of an operator list, sorted and de-duplicated.
func (p EffectivePolicy) List(id string) []string { return slices.Clone(p.lists[id]) }

func (p EffectivePolicy) RunsAllowedChanges() bool {
	return p.values[SettingAllowedChanges] == AllowedChangesRun
}

// Advisor reports whether the Fast/Advisor model should write advice for
// ask decisions. Advice is display-only: Evaluate never consults it.
func (p EffectivePolicy) Advisor() bool { return p.Profile == ProfileLLMAdvisor }

// OverrideCount returns how many settings come from overrides.
func (p EffectivePolicy) OverrideCount() int {
	count := 0
	for _, origin := range p.origins {
		if origin == OriginOverride {
			count++
		}
	}
	return count
}

// Summary is a short label such as "reasonable + 2 overrides".
func (p EffectivePolicy) Summary() string {
	label := strings.ReplaceAll(string(p.Profile), "_", " ")
	if count := p.OverrideCount(); count > 0 {
		suffix := "s"
		if count == 1 {
			suffix = ""
		}
		return fmt.Sprintf("%s + %d override%s", label, count, suffix)
	}
	return label
}

func validateValue(setting Setting, value string) error {
	switch setting.Kind {
	case KindDecision:
		if !Decision(value).Valid() {
			return fmt.Errorf("must be allow, ask, or deny")
		}
		return nil
	case KindBool:
		if value != "true" && value != "false" {
			return fmt.Errorf("must be true or false")
		}
		return nil
	case KindChoice:
		if !slices.Contains(settingChoices[setting.ID], value) {
			return fmt.Errorf("must be one of %s", strings.Join(settingChoices[setting.ID], ", "))
		}
		return nil
	case KindInt:
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < setting.Min || parsed > setting.Max {
			return fmt.Errorf("must be an integer from %d to %d", setting.Min, setting.Max)
		}
		return nil
	default:
		return fmt.Errorf("has unsupported value kind %q", setting.Kind)
	}
}

func validateRawLists(lists map[string][]string) error {
	for id, entries := range lists {
		if !listByID(id) {
			return fmt.Errorf("unknown security list %q", id)
		}
		for _, entry := range entries {
			if strings.TrimSpace(entry) == "" {
				return fmt.Errorf("security list %s: blank entry", id)
			}
		}
	}
	return nil
}

func validateListEntry(entry string) error {
	if entry == "" || len(entry) > maxListEntryByte || !utf8.ValidString(entry) {
		return fmt.Errorf("entries must be 1 to %d bytes of UTF-8", maxListEntryByte)
	}
	for _, r := range entry {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("entry %q contains a control character", entry)
		}
	}
	return nil
}
