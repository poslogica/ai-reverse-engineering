"""Tests for the MCP endpoint that shares the service's port with /v1.

They mock pyghidra so they run without Ghidra, and exercise the protocol
shape, the tool catalog and the shared-path confinement; the analysis itself
is covered by the live checks in docs/rea-style runs and is not re-run here.
"""

import importlib.util
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = tempfile.mkdtemp(prefix="ghidra-mcp-test-")
os.environ["SIDECAR_DATA_DIR"] = os.path.join(ROOT, "data")
os.environ["SHARED_DATA_DIR"] = os.path.join(ROOT, "shared")
os.makedirs(os.environ["SHARED_DATA_DIR"], exist_ok=True)

if "pyghidra" not in sys.modules:
    fake = mock.MagicMock()
    fake.__version__ = "test"
    sys.modules["pyghidra"] = fake

SPEC = importlib.util.spec_from_file_location(
    "ghidra_service", os.path.join(os.path.dirname(__file__), "server.py")
)
server = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(server)


class MCPTest(unittest.TestCase):
    def setUp(self):
        server.JOBS.clear()
        server.BY_SHA.clear()
        server.MCP_SESSIONS.clear()
        self.handler = object.__new__(server.Handler)
        self.handler._mcp_session = ""

    def call(self, method, params=None, ident=1):
        return self.handler.mcp_handle(
            {"jsonrpc": "2.0", "id": ident, "method": method, "params": params or {}}
        )

    def test_tool_catalog_is_stable(self):
        tools = [t["name"] for t in server.mcp_tools()]
        self.assertEqual(
            tools,
            [
                "status",
                "analyze",
                "job",
                "summary",
                "functions",
                "strings",
                "imports",
                "security",
                "decompile",
                "xrefs",
                "cancel",
            ],
        )

    def test_initialize_echoes_a_supported_protocol(self):
        reply = self.call("initialize", {"protocolVersion": "2025-11-25"})
        self.assertEqual(reply["result"]["protocolVersion"], "2025-11-25")
        self.assertEqual(reply["result"]["serverInfo"]["name"], "ghidra")
        self.assertTrue(self.handler._mcp_session)

    def test_notification_has_no_reply(self):
        self.assertIsNone(
            self.handler.mcp_handle(
                {"jsonrpc": "2.0", "method": "notifications/initialized"}
            )
        )

    def test_status_is_a_tool_result(self):
        reply = self.call("tools/call", {"name": "status", "arguments": {}})
        self.assertFalse(reply["result"].get("isError", False))
        self.assertEqual(reply["result"]["structuredContent"]["status"], "ok")

    def test_analyze_refuses_a_path_outside_the_shared_directory(self):
        reply = self.call(
            "tools/call",
            {"name": "analyze", "arguments": {"path": "/etc/passwd"}},
        )
        self.assertTrue(reply["result"]["isError"])
        self.assertIn("outside", reply["result"]["content"][0]["text"])

    def test_analyze_queues_a_file_and_deduplicates_bytes(self):
        target = os.path.join(server.SHARED_DATA_DIR, "sample.bin")
        with open(target, "wb") as fh:
            fh.write(b"not a real binary")
        first = self.call(
            "tools/call", {"name": "analyze", "arguments": {"path": target}}
        )["result"]["structuredContent"]
        second = self.call(
            "tools/call", {"name": "analyze", "arguments": {"path": target}}
        )["result"]["structuredContent"]
        self.assertFalse(first["cache_hit"])
        self.assertTrue(second["cache_hit"])
        self.assertEqual(first["job_id"], second["job_id"])


if __name__ == "__main__":
    unittest.main()
