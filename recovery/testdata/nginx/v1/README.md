# NGINX adapter fixtures (nginx-standalone-v1)

Real-world shaped configurations for the `nginx-standalone-v1` service
adapter grammar, written independently of its allowlist. `accept/*.conf`
must parse; each `reject/*.conf` starts with `# want: <text>` and must be
refused with an error containing that text. Every config runs against
`prodNGINXService()` (prefix `/lab`); includes resolve against `lab/` here,
as `/lab/...`. A grammar change that alters an outcome shows up as a fixture
diff; add a new versioned directory if the adapter version changes.
