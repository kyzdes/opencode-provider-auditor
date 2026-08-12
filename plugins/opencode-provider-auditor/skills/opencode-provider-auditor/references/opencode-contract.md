# OpenCode configuration contract

Use the live schema at `https://opencode.ai/config.json` and the official provider documentation at `https://opencode.ai/docs/providers/` as source truth.

## Provider mapping

For an OpenAI-compatible `/v1/chat/completions` endpoint, generate:

```json
{
  "provider": {
    "provider-id": {
      "npm": "@ai-sdk/openai-compatible",
      "name": "Display name",
      "options": {"baseURL": "https://router.example/v1"},
      "models": {}
    }
  }
}
```

Use `@ai-sdk/openai` only when the actual endpoint uses the OpenAI Responses API. Do not choose it from model names.

## Model fields

- `name`: catalog display name or model ID.
- `reasoning`: true only when the audit finds non-empty reasoning/thinking/analysis fields or positive reasoning tokens.
- `tool_call`: true only when a probe returns a structured `tool_calls` array with parseable arguments.
- `temperature`: true only when the parameter request succeeds. This proves acceptance, not necessarily behavioral effect.
- `interleaved`: `{"field":"reasoning_content"}` when that exact field was observed; otherwise false or omit.
- `cost.input` and `cost.output`: price per one million tokens.
- `limit.context`: catalog context limit when known.
- `limit.output`: catalog output limit when known. Do not invent one solely to satisfy the schema; omit the entire `limit` object when either required value is unknown.
- `modalities`: copy only catalog-backed modalities; default to text input/output for a text-only OpenAI-compatible audit.
- `variants`: add only controls accepted by the live endpoint. Mark misleading built-in variants disabled if required by OpenCode behavior.

Keep failed models in `models`; use conservative false capability flags. A catalog entry is not proof that the route works.

## Credentials

Prefer OpenCode's credential store through `/connect` or `opencode auth login --provider <id>`. The provider ID in auth must exactly match the config ID.

Environment auth is allowed only as an explicit alternative:

```json
{"options":{"apiKey":"{env:PROVIDER_API_KEY}"}}
```

Never place a literal key in the config. A file reference such as `{file:~/.secrets/provider-key}` is acceptable only when the user explicitly owns and secures that file.

## Merge and rollback

Merge the generated provider into the existing `provider` object. Preserve unrelated configuration. Set top-level `model` and `small_model` only when supplied. `--replace-providers` is destructive and requires explicit user intent.

Before writing, create a timestamped adjacent backup. Write through a temporary sibling file and replace atomically. If post-write OpenCode validation fails, restore the backup.
