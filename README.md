# OpenCode Provider Auditor

A dual Claude Code and Codex marketplace plugin for safely onboarding OpenAI-compatible routers into OpenCode.

The repository root is a Claude Code plugin source for URL-based marketplaces. The mirrored package under `plugins/opencode-provider-auditor/` is the Codex marketplace source; its canonical skill and deterministic script are shared by the Claude entrypoint.

It discovers every advertised model, dry-runs a bounded probe plan, verifies live availability and model capabilities, calculates test cost, renders a secret-free OpenCode configuration, and applies it atomically with backup and rollback.

## Safety properties

- API keys are read only from a named environment variable or an interactive OpenCode login.
- Reports never include raw credentials or raw response bodies.
- Live probes require an explicit `--live` flag and enforce model, request, output-token, and estimated-cost caps.
- Unknown catalog pricing blocks live probes unless explicitly accepted.
- Other OpenCode providers are preserved unless `--replace-providers` is explicitly used.
- Failed configuration validation restores the previous file.

## Install from this local checkout

Claude Code:

```bash
claude plugin marketplace add /path/to/opencode-provider-auditor
claude plugin install opencode-provider-auditor@opencode-provider-tools
```

Codex:

```bash
codex plugin marketplace add /path/to/opencode-provider-auditor
codex plugin add opencode-provider-auditor@opencode-provider-tools
```

Start a new task after installation so the client loads the skill.

## Development validation

```bash
python3 -m unittest discover -s tests -v
claude plugin validate --strict plugins/opencode-provider-auditor
claude plugin validate --strict .claude-plugin/marketplace.json
```

The plugin itself is under `plugins/opencode-provider-auditor/`; both marketplace manifests point to that same source tree.
