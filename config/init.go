package config

// Init creates a commented v2 config.yaml in the operator's config directory.
// It returns the path and refuses to overwrite any existing entry.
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

# Primary runs the agent. Set its connection name and provider's model ID.
# Fast handles quick tasks and writes advice on approvals with llm_advisor.
# If Fast is unset, it uses Primary. Uncomment the bindings and remove the {}.
models: {}
#  primary:
#    connection: main
#    model: your-primary-model
#  fast:
#    connection: main
#    model: your-fast-model

# Reasonable allows routine reads and asks before potentially risky actions.
security:
  version: 2
  profile: reasonable

# Unattended runs always require confinement. Interactive runs default to
# "preferred", which asks before running unconfined when the sandbox is
# unavailable. Set "required" to require confinement for interactive runs too.
# sandbox: required

# Names of extra environment variables to pass to eligible tool subprocesses.
env_passthrough: []
`
