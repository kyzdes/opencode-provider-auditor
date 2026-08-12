---
name: opencode-provider-auditor
description: Safely onboard and audit OpenAI-compatible API providers for OpenCode. Use when a user asks to add or replace an OpenCode provider or API key, import all advertised models including unavailable ones, determine live availability, tool/function calling, reasoning, streaming, JSON mode or parameter support, calculate probe cost, choose sensible default and small models, or generate/apply/rollback an OpenCode configuration for CLI or Desktop.
---

# OpenCode Provider Auditor

Audit the live API before declaring model capabilities, keep credentials out of transcripts and configuration, and treat discovery, probing, configuration, and smoke verification as separate evidence stages.

## Guardrails

- Never ask the user to paste a key into chat and never print, reveal, hash, partially display, or log it.
- Accept a key only through a named environment variable, an interactive OpenCode login prompt, or a secret manager sink. Prefer Keys Keeper when installed.
- Do not store `options.apiKey` as plaintext. Prefer OpenCode auth for Desktop compatibility; use `{env:NAME}` only when the user explicitly wants environment-based auth.
- Run `discover` and a dry audit plan before live probes. Report the request count and estimated cost before `--live`.
- Preserve unavailable models in the generated catalog. Mark a failed probe as unavailable or inconclusive; do not silently remove it.
- Back up the existing configuration before mutation. Removing other providers requires explicit user intent and `--replace-providers`.
- Do not infer tool calling or reasoning from a model name. Require structured `tool_calls` and non-empty reasoning fields or reasoning-token evidence.
- Treat accepted-but-ignored parameters as unproven, not supported.

## Workflow

Set the script path once:

```bash
AUDITOR="<skill-dir>/scripts/opencode_provider.py"
```

### 1. Capture the key safely

If Keys Keeper is available and the user says the key is in the clipboard:

```bash
keys add <credential-name> --from-clipboard --type api_key --service <host>
secret_dir="$(mktemp -d)"
chmod 700 "$secret_dir"
keys inject <credential-name> --file "$secret_dir/provider.env" --as PROVIDER_API_KEY
chmod 600 "$secret_dir/provider.env"
```

Source the file only in the command that runs the probe. Unset the variable and delete the temporary file afterward. Never run `keys reveal`.

If Keys Keeper is unavailable, ask the user to export `PROVIDER_API_KEY` in their own terminal or use the interactive OpenCode credential prompt.

### 2. Discover every advertised model

```bash
python3 "$AUDITOR" discover \
  --base-url https://router.example/v1 \
  --key-env PROVIDER_API_KEY \
  --output provider-catalog.json
```

Use `--catalog-url` for a richer provider catalog when `/models` omits pricing or context limits. Discovery records the full advertised list without filtering failed or disabled routes.

### 3. Plan and run capability probes

Start without `--live`:

```bash
python3 "$AUDITOR" audit \
  --base-url https://router.example/v1 \
  --catalog provider-catalog.json \
  --mode standard \
  --max-cost-usd 0.25 \
  --max-requests 250 \
  --output provider-audit.json
```

Inspect the plan, then rerun with `--live --key-env PROVIDER_API_KEY`. Use:

- `smoke`: availability, structured tool call, reasoning evidence.
- `standard`: smoke plus temperature, top-p, max-output, streaming, JSON mode, and reasoning-off control.
- `deep`: standard plus alternate reasoning controls and automatic tool choice.

If catalog pricing is absent, live execution refuses unless the user accepts the uncertainty with `--allow-unknown-pricing`. Keep `--max-requests` bounded even then.

### 4. Review evidence and choose defaults

Prefer a default agent model that is live, emits structured tool calls, exposes reasoning, and has a usable context limit. Prefer the cheapest live tool-capable model as the small model. Respect a user-named default when it passed the required checks; otherwise report the failed gate before choosing a fallback.

Read [references/report-schema.md](references/report-schema.md) when interpreting the JSON report or extending capability rules.

### 5. Render and apply a secret-free OpenCode config

```bash
python3 "$AUDITOR" render \
  --provider-id router-v1 \
  --display-name "Router v1" \
  --base-url https://router.example/v1 \
  --catalog provider-catalog.json \
  --audit provider-audit.json \
  --default-model vendor/agent-model \
  --small-model vendor/fast-model \
  --output opencode-provider.json

python3 "$AUDITOR" apply \
  --fragment opencode-provider.json \
  --config ~/.config/opencode/opencode.json
```

`apply` merges only the named provider by default, creates a timestamped backup, writes atomically, and validates via `opencode debug config` when available. Use `--replace-providers` only when the user explicitly asked to remove every other provider.

Read [references/opencode-contract.md](references/opencode-contract.md) before changing the generated field mapping.

### 6. Store the credential and smoke-test OpenCode

Run the interactive credential flow after the provider ID exists:

```bash
opencode auth login --provider router-v1
```

Tell the user to paste the key into that terminal prompt, not into chat. Then verify both the CLI and the merged config:

```bash
opencode auth list
opencode models router-v1
opencode run --pure --model router-v1/vendor/agent-model 'Reply with exactly OK.'
```

For a default agent model, add one read-only real-tool smoke and one reasoning smoke. Report exact OpenCode cost lines when present, plus the audit report's calculated total and completeness.

## Handoff status

Separate these claims:

- `discovered`: advertised by the catalog.
- `live-tested`: direct API probe completed.
- `configured`: OpenCode config and credential are present.
- `smoke-tested`: OpenCode completed a real request.
- `marketplace-ready`: manifests and validators pass.
- `published`: repository and marketplace entry are pushed and installation was verified from the remote source.
