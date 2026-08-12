# Audit report schema

The scripts emit JSON with `schema_version: 1` and never include credentials.

## Catalog

`discover` writes:

- `base_url`, `catalog_url`, and `discovered_at`.
- `models`: every advertised entry, preserving provider metadata when JSON-safe.
- normalized `id`, `name`, `context_window`, `output_limit`, `pricing`, and `modalities` when available.

Pricing is normalized to `input_per_1m` and `output_per_1m`. Unknown pricing remains absent.

## Audit plan and report

Without `--live`, `audit` writes a plan with:

- selected model IDs and mode;
- planned request count;
- request and output-token caps;
- preflight cost estimate and whether it is complete.

With `--live`, it additionally writes:

- `models[].availability`: `live`, `unavailable`, or `inconclusive`;
- per-probe HTTP outcome and latency without raw response bodies;
- `capabilities.tool_call`: `verified`, `accepted_no_call`, `rejected`, or `inconclusive`;
- `capabilities.reasoning`: `exposed`, `accepted_unproven`, `not_exposed`, or `inconclusive`;
- parameter, streaming, and JSON-mode evidence appropriate to the selected mode;
- aggregate token usage and calculated cost.

## Evidence rules

`verified` tool calling requires a non-empty structured `tool_calls` array. Plain text that looks like a function call does not count.

`exposed` reasoning requires a non-empty response field whose key contains `reasoning`, `thinking`, or `analysis`, or positive `reasoning_tokens`. An accepted `reasoning_effort` parameter without this evidence is `accepted_unproven`.

HTTP 2xx means a parameter was accepted. It does not prove that the provider honored the parameter semantically.

Network failures, timeouts, rate limits, and 5xx responses are `inconclusive`; repeat them before declaring a model unavailable.

## Cost completeness

- `complete`: every successful response had usable token counts and catalog pricing, or the provider returned an explicit request cost.
- `partial`: only some successful responses could be priced.
- `unknown`: no successful response could be priced.

The preflight estimate is a guardrail, not a billing guarantee. Providers can ignore token caps, add cached-token pricing, or charge differently from the advertised catalog.
