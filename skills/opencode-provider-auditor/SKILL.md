---
name: opencode-provider-auditor
description: Safely onboard and audit OpenAI-compatible API providers for OpenCode. Use when a user asks to add or replace an OpenCode provider or API key, import all advertised models including unavailable ones, determine live availability, tool/function calling, reasoning, streaming, JSON mode or parameter support, calculate probe cost, choose sensible default and small models, or generate/apply/rollback an OpenCode configuration for CLI or Desktop.
---

# OpenCode Provider Auditor

This is the Claude marketplace entrypoint. Before taking task actions, read the canonical workflow completely at:

`../../plugins/opencode-provider-auditor/skills/opencode-provider-auditor/SKILL.md`

Resolve every relative script or reference path from that canonical skill directory. Follow its secret-safety, cost-preflight, backup, rollback, and evidence requirements without weakening them.

The canonical implementation is shared with the Codex marketplace package so both clients run the same audited code.
