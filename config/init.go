// Creates the initial configuration in the selected directory.

package config

func Init() (string, error) {
	dir, err := Dir()
	if err != nil {
		return "", err
	}
	if _, err := saveConfigFile(dir, []byte(initialConfig), true); err != nil {
		return "", err
	}
	return PathIn(dir), nil
}

const initialConfig = `# CvkeHarness configuration format.
version: 2

# Add named provider connections. Uncomment the example and remove the {}.
# For credentials, use a reference such as env://OPENAI_API_KEY or
# file:///abs/path on Unix (the file must have mode 0600).
connections: {}
#  main:
#    provider: openai
#    api_key: env://OPENAI_API_KEY
#  anthropic:
#    provider: anthropic
#    api_key: env://ANTHROPIC_API_KEY
# A codex connection uses your ChatGPT subscription through the Codex CLI
# login (run "codex login" and choose Sign in with ChatGPT). It takes no
# api_key; the login is read from $CODEX_HOME/auth.json or ~/.codex/auth.json.
#  chatgpt:
#    provider: codex

# Primary runs the agent. Set its connection name and provider's model ID.
# Fast handles quick tasks and writes advice on approvals with llm_advisor.
# If Fast is unset, it uses Primary. Reviewer checks actions in the auto
# profile; a model from a different family than Primary works best. If
# Reviewer is unset, it uses Fast. Uncomment the bindings and remove the {}.
models: {}
#  primary:
#    connection: main
#    model: your-primary-model
#  fast:
#    connection: main
#    model: your-fast-model
#  reviewer:
#    connection: anthropic
#    model: your-reviewer-model

# Reasonable allows routine reads and asks before potentially risky actions.
# Auto runs project work in a sandbox without asking; a second model reviews
# other actions and asks when unsure. Home wipes and disk erasure are always
# blocked. The other profiles, except minimal, ask before each change.
# Minimal runs the changes it allows without asking and is meant for
# disposable machines and labs only; it still asks in a tainted session, for
# scheduled changes, for changes that cannot be undone on a PROD target and
# for critical system paths. Pin the behaviour with the override below (ask
# or run).
security:
  version: 2
  profile: reasonable
#  overrides:
#    approval.allowed_changes: ask

# Unattended runs always require confinement. Interactive runs default to
# "preferred", which asks before running unconfined when the sandbox is
# unavailable. Set "required" to require confinement for interactive runs too.
# sandbox: required

# Names of extra environment variables to pass to eligible tool subprocesses.
env_passthrough: []
`
