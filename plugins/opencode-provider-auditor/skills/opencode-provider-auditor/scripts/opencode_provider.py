#!/usr/bin/env python3
"""Discover, audit, cost, and configure OpenAI-compatible OpenCode providers.

The program reads credentials only from a named environment variable. It never
serializes a credential or a raw response body into its reports.
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Iterable


SCHEMA_VERSION = 1
USER_AGENT = "OpenCode-Provider-Auditor/0.1.1"
REDACTION_PATTERNS = [
    re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s,;]+"),
    re.compile(r"(?i)(api[_-]?key\s*[:=]\s*)[^\s,;]+"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{8,}\b"),
]


class AuditorError(RuntimeError):
    pass


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat()


def redact(text: str, credential: str | None = None) -> str:
    value = text
    if credential:
        value = value.replace(credential, "<redacted>")
    for pattern in REDACTION_PATTERNS:
        value = pattern.sub(
            lambda match: (match.group(1) if match.lastindex else "") + "<redacted>",
            value,
        )
    return value[:500]


def validate_url(value: str, allow_http: bool = False) -> str:
    parsed = urllib.parse.urlparse(value)
    if parsed.scheme not in {"https", "http"} or not parsed.netloc:
        raise AuditorError(f"Invalid HTTP URL: {value!r}")
    local = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
    if parsed.scheme != "https" and not (allow_http or local):
        raise AuditorError("Refusing non-HTTPS remote URL; pass --allow-http explicitly")
    if parsed.username or parsed.password:
        raise AuditorError("Credentials must not be embedded in URLs")
    return value.rstrip("/")


def read_json(path: str | Path) -> Any:
    try:
        return json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AuditorError(f"Cannot read JSON {path}: {exc}") from exc


def write_json(path: str | Path | None, data: Any) -> None:
    payload = json.dumps(data, ensure_ascii=False, indent=2, sort_keys=False) + "\n"
    if path in (None, "-"):
        sys.stdout.write(payload)
        return
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=target.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, target)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)


def require_key(env_name: str | None) -> str:
    if not env_name:
        raise AuditorError("A live request requires --key-env")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", env_name):
        raise AuditorError(f"Invalid environment variable name: {env_name!r}")
    value = os.environ.get(env_name, "")
    if not value:
        raise AuditorError(f"Environment variable {env_name} is empty or missing")
    return value


def outcome(status: int | None) -> str:
    if status is not None and 200 <= status < 300:
        return "accepted"
    if status is None or status in {408, 409, 425, 429} or (status and status >= 500):
        return "inconclusive"
    return "rejected"


def api_request(
    url: str,
    key: str | None,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    timeout: float = 60,
    stream: bool = False,
) -> dict[str, Any]:
    headers = {"Accept": "application/json", "User-Agent": USER_AGENT}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    encoded = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        encoded = json.dumps(body, separators=(",", ":")).encode("utf-8")
    request = urllib.request.Request(url, data=encoded, headers=headers, method=method)
    started = time.perf_counter()
    try:
        with urllib.request.urlopen(
            request, timeout=timeout, context=ssl.create_default_context()
        ) as response:
            status = response.status
            content_type = response.headers.get("content-type", "")
            if stream:
                return parse_stream(response, status, started)
            raw = response.read()
        try:
            data = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            data = None
        return {
            "status": status,
            "outcome": outcome(status),
            "latency_ms": round((time.perf_counter() - started) * 1000),
            "content_type": content_type.split(";", 1)[0],
            "data": data,
        }
    except urllib.error.HTTPError as exc:
        raw = exc.read(2048)
        try:
            parsed: Any = json.loads(raw.decode("utf-8")) if raw else None
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed = None
        message = ""
        if isinstance(parsed, dict):
            error = parsed.get("error")
            if isinstance(error, dict):
                message = str(error.get("message") or error.get("type") or "")
            elif error:
                message = str(error)
        return {
            "status": exc.code,
            "outcome": outcome(exc.code),
            "latency_ms": round((time.perf_counter() - started) * 1000),
            "error": redact(message or exc.reason.__str__(), key),
            "data": parsed,
        }
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return {
            "status": None,
            "outcome": "inconclusive",
            "latency_ms": round((time.perf_counter() - started) * 1000),
            "error": redact(f"{type(exc).__name__}: {exc}", key),
            "data": None,
        }


def parse_stream(response: Any, status: int, started: float) -> dict[str, Any]:
    events = 0
    done = False
    evidence: set[str] = set()
    usage: dict[str, Any] = {}
    for raw_line in response:
        try:
            line = raw_line.decode("utf-8").strip()
        except UnicodeDecodeError:
            continue
        if not line.startswith("data:"):
            continue
        payload = line[5:].strip()
        if payload == "[DONE]":
            done = True
            continue
        try:
            event = json.loads(payload)
        except json.JSONDecodeError:
            continue
        events += 1
        evidence.update(reasoning_evidence(event))
        if isinstance(event, dict) and isinstance(event.get("usage"), dict):
            usage = event["usage"]
    return {
        "status": status,
        "outcome": outcome(status),
        "latency_ms": round((time.perf_counter() - started) * 1000),
        "data": {"usage": usage} if usage else {},
        "stream": {
            "events": events,
            "done": done,
            "reasoning_fields": sorted(evidence),
        },
    }


def extract_models(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, dict):
        for key in ("data", "models"):
            if isinstance(payload.get(key), list):
                payload = payload[key]
                break
    if not isinstance(payload, list):
        raise AuditorError("Model catalog must be an array or contain data/models array")
    models: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in payload:
        if isinstance(item, str):
            item = {"id": item}
        if not isinstance(item, dict):
            continue
        model_id = item.get("id") or item.get("model") or item.get("name")
        if not isinstance(model_id, str) or not model_id.strip() or model_id in seen:
            continue
        seen.add(model_id)
        normalized = normalize_model(item, model_id)
        models.append(normalized)
    if not models:
        raise AuditorError("Model catalog did not contain usable model IDs")
    return models


def number_at(value: Any, *keys: str) -> float | None:
    current = value
    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    if isinstance(current, (int, float)) and not isinstance(current, bool):
        return float(current)
    return None


def first_number(value: Any, paths: Iterable[tuple[str, ...]]) -> float | None:
    for path in paths:
        found = number_at(value, *path)
        if found is not None:
            return found
    return None


def normalize_pricing(item: dict[str, Any]) -> dict[str, float] | None:
    input_price = first_number(
        item,
        [
            ("pricing", "input_per_1m"),
            ("pricing", "input_per_million"),
            ("cost", "input"),
            ("input_per_1m",),
        ],
    )
    output_price = first_number(
        item,
        [
            ("pricing", "output_per_1m"),
            ("pricing", "output_per_million"),
            ("cost", "output"),
            ("output_per_1m",),
        ],
    )
    if input_price is None or output_price is None:
        per_token_in = first_number(item, [("pricing", "input_per_token")])
        per_token_out = first_number(item, [("pricing", "output_per_token")])
        if per_token_in is not None and per_token_out is not None:
            input_price, output_price = per_token_in * 1_000_000, per_token_out * 1_000_000
    if input_price is None or output_price is None:
        return None
    return {"input_per_1m": input_price, "output_per_1m": output_price}


def normalize_model(item: dict[str, Any], model_id: str) -> dict[str, Any]:
    context = first_number(
        item,
        [
            ("context_window",),
            ("context_length",),
            ("limit", "context"),
        ],
    )
    output_limit = first_number(
        item,
        [
            ("output_limit",),
            ("max_output_tokens",),
            ("limit", "output"),
        ],
    )
    result: dict[str, Any] = {
        "id": model_id,
        "name": str(item.get("name") or model_id),
        "metadata": safe_metadata(item),
    }
    if context is not None:
        result["context_window"] = int(context)
    if output_limit is not None:
        result["output_limit"] = int(output_limit)
    pricing = normalize_pricing(item)
    if pricing:
        result["pricing"] = pricing
    modalities = item.get("modalities")
    if isinstance(modalities, dict):
        result["modalities"] = modalities
    return result


def safe_metadata(value: Any) -> Any:
    """Preserve catalog metadata while removing credential-shaped fields."""
    if isinstance(value, dict):
        safe: dict[str, Any] = {}
        for key, child in value.items():
            lowered = str(key).lower()
            if any(token in lowered for token in ("authorization", "api_key", "apikey", "secret", "token")):
                continue
            safe[str(key)] = safe_metadata(child)
        return safe
    if isinstance(value, list):
        return [safe_metadata(child) for child in value]
    if isinstance(value, str):
        return redact(value)
    return value


def command_discover(args: argparse.Namespace) -> int:
    base_url = validate_url(args.base_url, args.allow_http)
    catalog_url = validate_url(args.catalog_url, args.allow_http) if args.catalog_url else f"{base_url}/models"
    key = os.environ.get(args.key_env, "") if args.key_env else None
    result = api_request(catalog_url, key, timeout=args.timeout)
    if result["outcome"] != "accepted":
        raise AuditorError(
            f"Catalog request failed: status={result['status']} outcome={result['outcome']} error={result.get('error', '')}"
        )
    models = extract_models(result.get("data"))
    report = {
        "schema_version": SCHEMA_VERSION,
        "kind": "opencode-provider-catalog",
        "discovered_at": utc_now(),
        "base_url": base_url,
        "catalog_url": catalog_url,
        "model_count": len(models),
        "models": models,
    }
    write_json(args.output, report)
    return 0


def base_body(model: str, prompt: str, max_output: int) -> dict[str, Any]:
    return {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "stream": False,
        "max_completion_tokens": max_output,
    }


def tool_definition() -> list[dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {
                "name": "health_check",
                "description": "Return a health signal.",
                "parameters": {
                    "type": "object",
                    "properties": {"ok": {"type": "boolean"}},
                    "required": ["ok"],
                    "additionalProperties": False,
                },
            },
        }
    ]


def probes_for(mode: str, model: str, max_output: int) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []

    def add(name: str, body: dict[str, Any], stream: bool = False) -> None:
        result.append({"name": name, "body": body, "stream": stream})

    add("baseline", base_body(model, "Reply with exactly OK.", max_output))
    tool_body = base_body(model, "Call health_check exactly once. Do not answer with text.", max_output)
    tool_body["tools"] = tool_definition()
    tool_body["tool_choice"] = {
        "type": "function",
        "function": {"name": "health_check"},
    }
    add("tool_forced", tool_body)
    reasoning = base_body(model, "Compute 17 * 6. Return only the integer.", max_output)
    reasoning["reasoning_effort"] = "high"
    add("reasoning_high", reasoning)
    if mode in {"standard", "deep"}:
        temperature = base_body(model, "Reply with exactly OK.", max_output)
        temperature["temperature"] = 0
        add("temperature", temperature)
        top_p = base_body(model, "Reply with exactly OK.", max_output)
        top_p["top_p"] = 0.9
        add("top_p", top_p)
        add("max_completion_tokens", base_body(model, "Reply with exactly OK.", max_output))
        streaming = base_body(model, "Reply with exactly OK.", max_output)
        streaming["stream"] = True
        streaming["stream_options"] = {"include_usage": True}
        add("stream", streaming, stream=True)
        json_body = base_body(model, 'Return only {"ok":true}.', max_output)
        json_body["response_format"] = {"type": "json_object"}
        add("json_mode", json_body)
        reasoning_off = base_body(model, "Compute 17 * 6. Return only the integer.", max_output)
        reasoning_off["reasoning_effort"] = "none"
        add("reasoning_none", reasoning_off)
    if mode == "deep":
        for name, fields in (
            ("enable_thinking_true", {"enable_thinking": True}),
            ("thinking_enabled", {"thinking": {"type": "enabled"}}),
            ("enable_thinking_false", {"enable_thinking": False}),
            ("thinking_disabled", {"thinking": {"type": "disabled"}}),
        ):
            body = base_body(model, "Compute 17 * 6. Return only the integer.", max_output)
            body.update(fields)
            add(name, body)
        tool_auto = base_body(model, "Call health_check if it helps verify health.", max_output)
        tool_auto["tools"] = tool_definition()
        tool_auto["tool_choice"] = "auto"
        add("tool_auto", tool_auto)
    return result


def message(data: Any) -> dict[str, Any]:
    try:
        value = data["choices"][0]["message"]
    except (KeyError, IndexError, TypeError):
        return {}
    return value if isinstance(value, dict) else {}


def tool_evidence(data: Any) -> dict[str, Any]:
    calls = message(data).get("tool_calls")
    if not isinstance(calls, list) or not calls:
        return {"structured": False, "name": None, "arguments_json": False}
    first = calls[0] if isinstance(calls[0], dict) else {}
    function = first.get("function") if isinstance(first.get("function"), dict) else {}
    arguments = function.get("arguments")
    valid = isinstance(arguments, dict)
    if isinstance(arguments, str):
        try:
            json.loads(arguments)
            valid = True
        except json.JSONDecodeError:
            valid = False
    return {
        "structured": True,
        "name": function.get("name"),
        "arguments_json": valid,
    }


def reasoning_evidence(data: Any) -> list[str]:
    found: set[str] = set()

    def walk(value: Any, path: str = "") -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                child_path = f"{path}.{key}" if path else str(key)
                lowered = str(key).lower()
                if any(token in lowered for token in ("reasoning", "thinking", "analysis")):
                    if child not in (None, "", [], {}, 0, False):
                        found.add(child_path)
                walk(child, child_path)
        elif isinstance(value, list):
            for index, child in enumerate(value):
                walk(child, f"{path}[{index}]")

    walk(data)
    return sorted(found)


def content_text(data: Any) -> str:
    content = message(data).get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(
            str(item.get("text", "")) for item in content if isinstance(item, dict)
        )
    return ""


def usage_from(result: dict[str, Any]) -> dict[str, int]:
    data = result.get("data")
    usage = data.get("usage") if isinstance(data, dict) else None
    if not isinstance(usage, dict):
        return {}
    prompt = usage.get("prompt_tokens", usage.get("input_tokens", 0))
    completion = usage.get("completion_tokens", usage.get("output_tokens", 0))
    total = usage.get("total_tokens", 0)
    return {
        "input_tokens": int(prompt) if isinstance(prompt, (int, float)) else 0,
        "output_tokens": int(completion) if isinstance(completion, (int, float)) else 0,
        "total_tokens": int(total) if isinstance(total, (int, float)) else 0,
    }


def explicit_cost(result: dict[str, Any]) -> float | None:
    data = result.get("data")
    if not isinstance(data, dict):
        return None
    candidates = [data.get("cost")]
    usage = data.get("usage")
    if isinstance(usage, dict):
        candidates.extend([usage.get("cost"), usage.get("total_cost")])
    for value in candidates:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value)
    return None


def calculate_cost(result: dict[str, Any], model_meta: dict[str, Any]) -> tuple[float | None, str]:
    provider_cost = explicit_cost(result)
    if provider_cost is not None:
        return provider_cost, "provider"
    usage = usage_from(result)
    pricing = model_meta.get("pricing")
    if not usage or not isinstance(pricing, dict):
        return None, "unknown"
    input_price = pricing.get("input_per_1m")
    output_price = pricing.get("output_per_1m")
    if not isinstance(input_price, (int, float)) or not isinstance(output_price, (int, float)):
        return None, "unknown"
    value = (
        usage["input_tokens"] * float(input_price)
        + usage["output_tokens"] * float(output_price)
    ) / 1_000_000
    return value, "catalog"


def sanitize_probe(name: str, result: dict[str, Any], model_meta: dict[str, Any]) -> dict[str, Any]:
    data = result.get("data")
    safe: dict[str, Any] = {
        "name": name,
        "status": result.get("status"),
        "outcome": result.get("outcome"),
        "latency_ms": result.get("latency_ms"),
    }
    if result.get("error"):
        safe["error"] = result["error"]
    usage = usage_from(result)
    if usage:
        safe["usage"] = usage
    price, source = calculate_cost(result, model_meta)
    if price is not None:
        safe["cost_usd"] = round(price, 9)
        safe["cost_source"] = source
    evidence = reasoning_evidence(data)
    if evidence:
        safe["reasoning_fields"] = evidence
    if name.startswith("tool"):
        safe["tool_call"] = tool_evidence(data)
    if name == "stream":
        safe["stream"] = result.get("stream", {})
    if name == "json_mode" and result.get("outcome") == "accepted":
        try:
            safe["valid_json_object"] = isinstance(json.loads(content_text(data)), dict)
        except json.JSONDecodeError:
            safe["valid_json_object"] = False
    return safe


def capability_summary(probes: list[dict[str, Any]]) -> dict[str, Any]:
    by_name = {row["name"]: row for row in probes}
    baseline = by_name.get("baseline", {})
    if baseline.get("outcome") == "accepted":
        availability = "live"
    elif baseline.get("outcome") == "rejected":
        availability = "unavailable"
    else:
        availability = "inconclusive"
    tool_rows = [row for row in probes if row["name"].startswith("tool")]
    if not tool_rows:
        tool_status = "not_tested"
    elif any(row.get("tool_call", {}).get("structured") for row in tool_rows):
        tool_status = "verified"
    elif any(row.get("outcome") == "accepted" for row in tool_rows):
        tool_status = "accepted_no_call"
    elif any(row.get("outcome") == "inconclusive" for row in tool_rows):
        tool_status = "inconclusive"
    else:
        tool_status = "rejected"
    reasoning_rows = [row for row in probes if "reasoning" in row["name"] or "thinking" in row["name"]]
    if not reasoning_rows:
        reasoning_status = "inconclusive" if availability != "live" else "not_tested"
    elif any(row.get("reasoning_fields") for row in reasoning_rows):
        reasoning_status = "exposed"
    elif availability != "live":
        reasoning_status = "inconclusive"
    elif any(row.get("outcome") == "accepted" for row in reasoning_rows):
        reasoning_status = "accepted_unproven"
    elif any(row.get("outcome") == "inconclusive" for row in reasoning_rows):
        reasoning_status = "inconclusive"
    else:
        reasoning_status = "not_exposed"
    parameters = {
        name: by_name[name].get("outcome")
        for name in ("temperature", "top_p", "max_completion_tokens")
        if name in by_name
    }
    stream = by_name.get("stream")
    json_mode = by_name.get("json_mode")
    return {
        "availability": availability,
        "tool_call": tool_status,
        "reasoning": reasoning_status,
        "parameters": parameters,
        "stream": (
            "verified"
            if stream and stream.get("outcome") == "accepted" and stream.get("stream", {}).get("events", 0) > 0
            else (stream.get("outcome") if stream else "not_tested")
        ),
        "json_mode": (
            "verified"
            if json_mode and json_mode.get("valid_json_object")
            else (json_mode.get("outcome") if json_mode else "not_tested")
        ),
    }


def select_models(catalog: dict[str, Any], selector: str | None, max_models: int) -> list[dict[str, Any]]:
    values = catalog.get("models")
    if not isinstance(values, list):
        raise AuditorError("Catalog does not contain a models array")
    index = {row.get("id"): row for row in values if isinstance(row, dict) and isinstance(row.get("id"), str)}
    if selector:
        ids = [part.strip() for part in selector.split(",") if part.strip()]
        missing = [model_id for model_id in ids if model_id not in index]
        if missing:
            raise AuditorError(f"Models missing from catalog: {', '.join(missing)}")
        selected = [index[model_id] for model_id in ids]
    else:
        selected = list(index.values())
    if len(selected) > max_models:
        raise AuditorError(
            f"Selected {len(selected)} models, exceeding --max-models={max_models}; raise it explicitly"
        )
    return selected


def preflight_cost(models: list[dict[str, Any]], request_count_per_model: int, max_output: int) -> dict[str, Any]:
    total = 0.0
    priced = 0
    for model in models:
        pricing = model.get("pricing")
        if not isinstance(pricing, dict):
            continue
        inp, out = pricing.get("input_per_1m"), pricing.get("output_per_1m")
        if not isinstance(inp, (int, float)) or not isinstance(out, (int, float)):
            continue
        priced += 1
        per_request = (128 * float(inp) + max_output * float(out)) / 1_000_000
        total += request_count_per_model * per_request
    return {
        "estimated_usd": round(total, 9),
        "pricing_complete": priced == len(models),
        "priced_models": priced,
        "total_models": len(models),
        "assumed_input_tokens_per_request": 128,
        "max_output_tokens_per_request": max_output,
    }


def command_audit(args: argparse.Namespace) -> int:
    base_url = validate_url(args.base_url, args.allow_http)
    catalog = read_json(args.catalog)
    selected = select_models(catalog, args.models, args.max_models)
    sample_probes = probes_for(args.mode, "model", args.max_output_tokens)
    request_count = len(sample_probes) * len(selected)
    if request_count > args.max_requests:
        raise AuditorError(
            f"Plan requires {request_count} requests, exceeding --max-requests={args.max_requests}"
        )
    estimate = preflight_cost(selected, len(sample_probes), args.max_output_tokens)
    if estimate["estimated_usd"] > args.max_cost_usd:
        raise AuditorError(
            f"Estimated ${estimate['estimated_usd']:.6f} exceeds --max-cost-usd=${args.max_cost_usd:.6f}"
        )
    plan: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "kind": "opencode-provider-audit",
        "created_at": utc_now(),
        "live": bool(args.live),
        "base_url": base_url,
        "mode": args.mode,
        "model_ids": [row["id"] for row in selected],
        "planned_requests": request_count,
        "max_requests": args.max_requests,
        "max_output_tokens": args.max_output_tokens,
        "max_cost_usd": args.max_cost_usd,
        "preflight_cost": estimate,
    }
    if not args.live:
        write_json(args.output, plan)
        return 0
    if not estimate["pricing_complete"] and not args.allow_unknown_pricing:
        raise AuditorError(
            "Catalog pricing is incomplete; add pricing or pass --allow-unknown-pricing after user approval"
        )
    key = require_key(args.key_env)
    endpoint = f"{base_url}/chat/completions"
    model_results: list[dict[str, Any]] = []
    actual_requests = 0
    priced_requests = 0
    total_cost = 0.0
    total_input = 0
    total_output = 0
    for model_meta in selected:
        rows: list[dict[str, Any]] = []
        for probe in probes_for(args.mode, model_meta["id"], args.max_output_tokens):
            result = api_request(
                endpoint,
                key,
                method="POST",
                body=probe["body"],
                timeout=args.timeout,
                stream=probe["stream"],
            )
            actual_requests += 1
            safe = sanitize_probe(probe["name"], result, model_meta)
            usage = safe.get("usage", {})
            total_input += int(usage.get("input_tokens", 0))
            total_output += int(usage.get("output_tokens", 0))
            if "cost_usd" in safe:
                priced_requests += 1
                total_cost += float(safe["cost_usd"])
            rows.append(safe)
            if probe["name"] == "baseline" and result.get("status") in {401, 403}:
                raise AuditorError(
                    f"Provider rejected authentication with HTTP {result['status']}; aborting remaining probes"
                )
            if probe["name"] == "baseline" and result.get("outcome") != "accepted":
                break
        caps = capability_summary(rows)
        model_results.append(
            {
                "id": model_meta["id"],
                "availability": caps.pop("availability"),
                "capabilities": caps,
                "probes": rows,
            }
        )
    successful = sum(
        1 for model in model_results for row in model["probes"] if row["outcome"] == "accepted"
    )
    if priced_requests == successful and successful:
        completeness = "complete"
    elif priced_requests:
        completeness = "partial"
    else:
        completeness = "unknown"
    plan.update(
        {
            "completed_at": utc_now(),
            "actual_requests": actual_requests,
            "usage": {
                "input_tokens": total_input,
                "output_tokens": total_output,
            },
            "cost": {
                "usd": round(total_cost, 9),
                "completeness": completeness,
                "priced_successful_requests": priced_requests,
                "successful_requests": successful,
            },
            "models": model_results,
        }
    )
    write_json(args.output, plan)
    return 0


def audit_index(audit: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    if not audit:
        return {}
    values = audit.get("models")
    if not isinstance(values, list):
        return {}
    return {
        row["id"]: row
        for row in values
        if isinstance(row, dict) and isinstance(row.get("id"), str)
    }


def observed_reasoning_field(audit_model: dict[str, Any]) -> str | None:
    for probe in audit_model.get("probes", []):
        if not isinstance(probe, dict):
            continue
        for path in probe.get("reasoning_fields", []):
            if not isinstance(path, str):
                continue
            key = path.rsplit(".", 1)[-1]
            if key in {"reasoning", "reasoning_content", "reasoning_text"}:
                return key
    return None


def model_config(
    model_meta: dict[str, Any],
    audit_model: dict[str, Any] | None,
    is_default: bool,
) -> dict[str, Any]:
    audit_model = audit_model or {}
    caps = audit_model.get("capabilities") if isinstance(audit_model.get("capabilities"), dict) else {}
    reasoning = caps.get("reasoning") == "exposed"
    tools = caps.get("tool_call") == "verified"
    parameters = caps.get("parameters") if isinstance(caps.get("parameters"), dict) else {}
    result: dict[str, Any] = {
        "name": str(model_meta.get("name") or model_meta["id"]),
        "attachment": False,
        "reasoning": reasoning,
        "temperature": parameters.get("temperature") == "accepted",
        "tool_call": tools,
        "modalities": model_meta.get("modalities")
        if isinstance(model_meta.get("modalities"), dict)
        else {"input": ["text"], "output": ["text"]},
    }
    field = observed_reasoning_field(audit_model)
    result["interleaved"] = {"field": field} if reasoning and field else False
    pricing = model_meta.get("pricing")
    if isinstance(pricing, dict):
        inp, out = pricing.get("input_per_1m"), pricing.get("output_per_1m")
        if isinstance(inp, (int, float)) and isinstance(out, (int, float)):
            result["cost"] = {"input": inp, "output": out}
    context, output_limit = model_meta.get("context_window"), model_meta.get("output_limit")
    if isinstance(context, int) and isinstance(output_limit, int):
        result["limit"] = {"context": context, "output": output_limit}
    if reasoning:
        result["variants"] = {
            "none": {"reasoningEffort": "none"},
            "high": {"reasoningEffort": "high"},
        }
        if is_default:
            result["options"] = {"reasoningEffort": "high"}
    return result


def command_render(args: argparse.Namespace) -> int:
    provider_id = args.provider_id.strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", provider_id):
        raise AuditorError("Provider ID must contain only letters, digits, dot, underscore, and hyphen")
    base_url = validate_url(args.base_url, args.allow_http)
    catalog = read_json(args.catalog)
    models = select_models(catalog, args.models, args.max_models)
    by_id = {row["id"]: row for row in models}
    if args.default_model not in by_id:
        raise AuditorError("--default-model is missing from the selected catalog")
    if args.small_model and args.small_model not in by_id:
        raise AuditorError("--small-model is missing from the selected catalog")
    audit = read_json(args.audit) if args.audit else None
    audited = audit_index(audit)
    options: dict[str, Any] = {"baseURL": base_url}
    if args.api_key_env:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", args.api_key_env):
            raise AuditorError("Invalid --api-key-env name")
        options["apiKey"] = f"{{env:{args.api_key_env}}}"
    provider_models = {
        model["id"]: model_config(model, audited.get(model["id"]), model["id"] == args.default_model)
        for model in models
    }
    fragment: dict[str, Any] = {
        "$schema": "https://opencode.ai/config.json",
        "provider": {
            provider_id: {
                "npm": args.npm,
                "name": args.display_name,
                "options": options,
                "models": provider_models,
            }
        },
        "model": f"{provider_id}/{args.default_model}",
    }
    if args.small_model:
        fragment["small_model"] = f"{provider_id}/{args.small_model}"
    write_json(args.output, fragment)
    return 0


def assert_secret_free(value: Any, path: str = "") -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            child_path = f"{path}.{key}" if path else key
            lowered = key.lower()
            if lowered in {"apikey", "api_key", "authorization"} and isinstance(child, str):
                if not (child.startswith("{env:") or child.startswith("{file:")):
                    raise AuditorError(f"Refusing literal credential at {child_path}")
            assert_secret_free(child, child_path)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            assert_secret_free(child, f"{path}[{index}]")


def validate_fragment(fragment: Any) -> dict[str, Any]:
    if not isinstance(fragment, dict):
        raise AuditorError("Config fragment must be a JSON object")
    allowed = {"$schema", "provider", "model", "small_model"}
    extra = set(fragment) - allowed
    if extra:
        raise AuditorError(f"Unsupported top-level fragment keys: {', '.join(sorted(extra))}")
    providers = fragment.get("provider")
    if not isinstance(providers, dict) or len(providers) != 1:
        raise AuditorError("Fragment must contain exactly one provider")
    assert_secret_free(fragment)
    return fragment


def adjacent_backup(config: Path, label: str) -> Path:
    stamp = dt.datetime.now().strftime("%Y%m%dT%H%M%S")
    return config.with_name(f"{config.name}.{label}-{stamp}")


def atomic_write_config(path: Path, data: dict[str, Any], mode: int | None = None) -> None:
    payload = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        if mode is not None:
            os.chmod(temp_name, mode)
        os.replace(temp_name, path)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)


def validate_opencode(config: Path, timeout: int) -> dict[str, Any]:
    binary = shutil.which("opencode")
    if not binary:
        return {"status": "skipped", "reason": "opencode executable not found"}
    env = os.environ.copy()
    env["OPENCODE_CONFIG"] = str(config)
    try:
        result = subprocess.run(
            [binary, "debug", "config"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise AuditorError(f"OpenCode validation timed out after {timeout}s") from exc
    if result.returncode:
        raise AuditorError(f"OpenCode validation failed: {redact(result.stderr)}")
    return {"status": "passed", "command": "opencode debug config"}


def command_apply(args: argparse.Namespace) -> int:
    fragment = validate_fragment(read_json(args.fragment))
    config = Path(args.config).expanduser().resolve()
    config.parent.mkdir(parents=True, exist_ok=True)
    if config.exists():
        current = read_json(config)
        if not isinstance(current, dict):
            raise AuditorError("Existing OpenCode config is not a JSON object")
        mode = config.stat().st_mode & 0o777
        backup = adjacent_backup(config, "backup-before-provider-auditor")
        shutil.copy2(config, backup)
    else:
        current = {}
        mode = 0o600
        backup = None
    merged = copy.deepcopy(current)
    merged["$schema"] = fragment.get("$schema", "https://opencode.ai/config.json")
    if args.replace_providers:
        merged["provider"] = copy.deepcopy(fragment["provider"])
    else:
        providers = merged.get("provider")
        if providers is None:
            providers = {}
            merged["provider"] = providers
        if not isinstance(providers, dict):
            raise AuditorError("Existing provider config is not an object")
        providers.update(copy.deepcopy(fragment["provider"]))
    for key in ("model", "small_model"):
        if key in fragment:
            merged[key] = fragment[key]
    atomic_write_config(config, merged, mode)
    try:
        validation = validate_opencode(config, args.validation_timeout)
    except Exception:
        if backup:
            shutil.copy2(backup, config)
        else:
            config.unlink(missing_ok=True)
        raise
    write_json(
        args.output,
        {
            "status": "applied",
            "config": str(config),
            "backup": str(backup) if backup else None,
            "providers_replaced": bool(args.replace_providers),
            "validation": validation,
        },
    )
    return 0


def command_rollback(args: argparse.Namespace) -> int:
    config = Path(args.config).expanduser().resolve()
    backup = Path(args.backup).expanduser().resolve()
    if not config.exists() or not backup.is_file():
        raise AuditorError("Both current config and backup must exist")
    if backup.parent != config.parent:
        raise AuditorError("Backup must be adjacent to the config")
    restored = read_json(backup)
    if not isinstance(restored, dict):
        raise AuditorError("Backup is not a JSON object")
    safety = adjacent_backup(config, "backup-before-rollback")
    shutil.copy2(config, safety)
    mode = config.stat().st_mode & 0o777
    atomic_write_config(config, restored, mode)
    try:
        validation = validate_opencode(config, args.validation_timeout)
    except Exception:
        shutil.copy2(safety, config)
        raise
    write_json(
        args.output,
        {
            "status": "rolled_back",
            "config": str(config),
            "restored_from": str(backup),
            "pre_rollback_backup": str(safety),
            "validation": validation,
        },
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Discover, audit, cost, and configure OpenAI-compatible OpenCode providers."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    discover = sub.add_parser("discover", help="fetch and normalize an advertised model catalog")
    discover.add_argument("--base-url", required=True)
    discover.add_argument("--catalog-url")
    discover.add_argument("--key-env")
    discover.add_argument("--allow-http", action="store_true")
    discover.add_argument("--timeout", type=float, default=30)
    discover.add_argument("--output", default="-")
    discover.set_defaults(func=command_discover)

    audit = sub.add_parser("audit", help="plan or execute capability probes")
    audit.add_argument("--base-url", required=True)
    audit.add_argument("--catalog", required=True)
    audit.add_argument("--models", help="comma-separated model IDs; defaults to every catalog model")
    audit.add_argument("--mode", choices=("smoke", "standard", "deep"), default="smoke")
    audit.add_argument("--live", action="store_true")
    audit.add_argument("--key-env")
    audit.add_argument("--allow-http", action="store_true")
    audit.add_argument("--allow-unknown-pricing", action="store_true")
    audit.add_argument("--max-models", type=int, default=50)
    audit.add_argument("--max-requests", type=int, default=250)
    audit.add_argument("--max-output-tokens", type=int, default=32)
    audit.add_argument("--max-cost-usd", type=float, default=0.25)
    audit.add_argument("--timeout", type=float, default=60)
    audit.add_argument("--output", default="-")
    audit.set_defaults(func=command_audit)

    render = sub.add_parser("render", help="generate a secret-free OpenCode config fragment")
    render.add_argument("--provider-id", required=True)
    render.add_argument("--display-name", required=True)
    render.add_argument("--base-url", required=True)
    render.add_argument("--catalog", required=True)
    render.add_argument("--audit")
    render.add_argument("--models", help="comma-separated model IDs; defaults to every catalog model")
    render.add_argument("--default-model", required=True)
    render.add_argument("--small-model")
    render.add_argument("--api-key-env")
    render.add_argument("--npm", default="@ai-sdk/openai-compatible")
    render.add_argument("--allow-http", action="store_true")
    render.add_argument("--max-models", type=int, default=1000)
    render.add_argument("--output", default="-")
    render.set_defaults(func=command_render)

    apply_cmd = sub.add_parser("apply", help="merge a fragment into OpenCode with backup")
    apply_cmd.add_argument("--fragment", required=True)
    apply_cmd.add_argument("--config", default="~/.config/opencode/opencode.json")
    apply_cmd.add_argument("--replace-providers", action="store_true")
    apply_cmd.add_argument("--validation-timeout", type=int, default=30)
    apply_cmd.add_argument("--output", default="-")
    apply_cmd.set_defaults(func=command_apply)

    rollback = sub.add_parser("rollback", help="restore an adjacent backup safely")
    rollback.add_argument("--config", required=True)
    rollback.add_argument("--backup", required=True)
    rollback.add_argument("--validation-timeout", type=int, default=30)
    rollback.add_argument("--output", default="-")
    rollback.set_defaults(func=command_rollback)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except AuditorError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
