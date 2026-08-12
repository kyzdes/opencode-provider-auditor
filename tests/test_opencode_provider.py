from __future__ import annotations

import argparse
import importlib.util
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = (
    ROOT
    / "plugins"
    / "opencode-provider-auditor"
    / "skills"
    / "opencode-provider-auditor"
    / "scripts"
    / "opencode_provider.py"
)
SPEC = importlib.util.spec_from_file_location("opencode_provider", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class FakeProvider(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt: str, *args: object) -> None:
        return

    def send_json(self, value: object, status: int = 200) -> None:
        payload = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/v1/models":
            self.send_json(
                {
                    "data": [
                        {
                            "id": "agent-model",
                            "pricing": {"input_per_1m": 1, "output_per_1m": 3},
                            "context_window": 128000,
                            "output_limit": 8192,
                            "internal_token": "must-not-survive",
                        },
                        {
                            "id": "offline-model",
                            "pricing": {"input_per_1m": 0.1, "output_per_1m": 0.2},
                        },
                    ]
                }
            )
            return
        self.send_json({"error": "not found"}, 404)

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("content-length", "0"))
        body = json.loads(self.rfile.read(length))
        if body.get("model") == "offline-model":
            self.send_json({"error": {"message": "route down"}}, 502)
            return
        if body.get("stream"):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            self.wfile.write(
                b'data: {"choices":[{"delta":{"content":"OK"}}]}\n\n'
                b'data: {"usage":{"prompt_tokens":4,"completion_tokens":2,"total_tokens":6}}\n\n'
                b"data: [DONE]\n\n"
            )
            return
        message: dict[str, object] = {"role": "assistant", "content": "OK"}
        if body.get("tools"):
            message = {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": "health_check", "arguments": '{"ok":true}'},
                    }
                ],
            }
        if body.get("reasoning_effort") == "high":
            message["reasoning_content"] = "internal reasoning"
            message["content"] = "102"
        if body.get("response_format"):
            message["content"] = '{"ok":true}'
        self.send_json(
            {
                "choices": [{"message": message}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 4, "total_tokens": 14},
            }
        )


class ProviderAuditorTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), FakeProvider)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}/v1"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        os.environ["TEST_PROVIDER_KEY"] = "sk-unit-test-secret"
        self.addCleanup(os.environ.pop, "TEST_PROVIDER_KEY", None)

    def discover(self) -> Path:
        output = self.directory / "catalog.json"
        code = MODULE.main(
            [
                "discover",
                "--base-url",
                self.base_url,
                "--key-env",
                "TEST_PROVIDER_KEY",
                "--output",
                str(output),
            ]
        )
        self.assertEqual(code, 0)
        return output

    def test_discover_scrubs_secret_shaped_metadata(self) -> None:
        catalog = json.loads(self.discover().read_text())
        self.assertEqual(catalog["model_count"], 2)
        serialized = json.dumps(catalog)
        self.assertNotIn("must-not-survive", serialized)
        self.assertNotIn("internal_token", serialized)
        self.assertNotIn("sk-unit-test-secret", serialized)

    def test_standard_audit_verifies_tools_reasoning_stream_json_and_cost(self) -> None:
        catalog = self.discover()
        plan_path = self.directory / "plan.json"
        self.assertEqual(
            MODULE.main(
                [
                    "audit",
                    "--base-url",
                    self.base_url,
                    "--catalog",
                    str(catalog),
                    "--mode",
                    "standard",
                    "--max-requests",
                    "20",
                    "--output",
                    str(plan_path),
                ]
            ),
            0,
        )
        plan = json.loads(plan_path.read_text())
        self.assertFalse(plan["live"])
        self.assertEqual(plan["planned_requests"], 18)

        report_path = self.directory / "audit.json"
        self.assertEqual(
            MODULE.main(
                [
                    "audit",
                    "--base-url",
                    self.base_url,
                    "--catalog",
                    str(catalog),
                    "--mode",
                    "standard",
                    "--live",
                    "--key-env",
                    "TEST_PROVIDER_KEY",
                    "--max-requests",
                    "20",
                    "--output",
                    str(report_path),
                ]
            ),
            0,
        )
        report = json.loads(report_path.read_text())
        live, offline = report["models"]
        self.assertEqual(live["availability"], "live")
        self.assertEqual(live["capabilities"]["tool_call"], "verified")
        self.assertEqual(live["capabilities"]["reasoning"], "exposed")
        self.assertEqual(live["capabilities"]["stream"], "verified")
        self.assertEqual(live["capabilities"]["json_mode"], "verified")
        self.assertEqual(offline["availability"], "inconclusive")
        self.assertEqual(len(offline["probes"]), 1)
        self.assertEqual(report["actual_requests"], 10)
        self.assertEqual(report["cost"]["completeness"], "complete")
        self.assertGreater(report["cost"]["usd"], 0)
        self.assertNotIn("sk-unit-test-secret", report_path.read_text())

    def test_render_and_apply_preserve_other_providers(self) -> None:
        catalog = self.discover()
        audit_path = self.directory / "audit.json"
        self.assertEqual(
            MODULE.main(
                [
                    "audit",
                    "--base-url",
                    self.base_url,
                    "--catalog",
                    str(catalog),
                    "--models",
                    "agent-model",
                    "--live",
                    "--key-env",
                    "TEST_PROVIDER_KEY",
                    "--output",
                    str(audit_path),
                ]
            ),
            0,
        )
        fragment = self.directory / "fragment.json"
        self.assertEqual(
            MODULE.main(
                [
                    "render",
                    "--provider-id",
                    "test-router",
                    "--display-name",
                    "Test Router",
                    "--base-url",
                    self.base_url,
                    "--catalog",
                    str(catalog),
                    "--audit",
                    str(audit_path),
                    "--default-model",
                    "agent-model",
                    "--small-model",
                    "offline-model",
                    "--output",
                    str(fragment),
                ]
            ),
            0,
        )
        generated = json.loads(fragment.read_text())
        models = generated["provider"]["test-router"]["models"]
        self.assertEqual(set(models), {"agent-model", "offline-model"})
        self.assertTrue(models["agent-model"]["tool_call"])
        self.assertTrue(models["agent-model"]["reasoning"])
        self.assertNotIn("apiKey", generated["provider"]["test-router"]["options"])

        config = self.directory / "opencode.json"
        config.write_text(json.dumps({"provider": {"existing": {"models": {}}}, "theme": "dark"}))
        args = argparse.Namespace(
            fragment=str(fragment),
            config=str(config),
            replace_providers=False,
            validation_timeout=1,
            output=str(self.directory / "apply.json"),
        )
        with mock.patch.object(MODULE, "validate_opencode", return_value={"status": "passed"}):
            self.assertEqual(MODULE.command_apply(args), 0)
        applied = json.loads(config.read_text())
        self.assertEqual(set(applied["provider"]), {"existing", "test-router"})
        self.assertEqual(applied["theme"], "dark")
        result = json.loads((self.directory / "apply.json").read_text())
        self.assertTrue(Path(result["backup"]).is_file())

    def test_literal_api_key_is_rejected(self) -> None:
        with self.assertRaises(MODULE.AuditorError):
            MODULE.validate_fragment(
                {
                    "provider": {
                        "bad": {
                            "options": {"apiKey": "sk-plaintext-secret"},
                            "models": {},
                        }
                    }
                }
            )

    def test_repository_root_is_a_valid_claude_plugin_source(self) -> None:
        root_manifest = ROOT / ".claude-plugin" / "plugin.json"
        root_skill = ROOT / "skills" / "opencode-provider-auditor" / "SKILL.md"
        self.assertTrue(root_manifest.is_file())
        self.assertTrue(root_skill.is_file())
        manifest = json.loads(root_manifest.read_text())
        self.assertEqual(manifest["name"], "opencode-provider-auditor")
        self.assertEqual(manifest["version"], "0.1.1")
        canonical = (
            ROOT
            / "plugins"
            / "opencode-provider-auditor"
            / "skills"
            / "opencode-provider-auditor"
            / "SKILL.md"
        )
        self.assertTrue(canonical.is_file())


if __name__ == "__main__":
    unittest.main()
