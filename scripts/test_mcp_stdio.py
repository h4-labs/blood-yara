#!/usr/bin/env python3
"""End-to-end stdio MCP protocol test for blood-yara (7 tools + error codes)."""
import json
import subprocess
import sys

BIN = sys.argv[1]
SAMPLE = sys.argv[2]

live = subprocess.Popen([BIN, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
try:
    live.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 99, "method": "initialize", "params": {"protocolVersion": "2026-07-28"}}) + "\n")
    live.stdin.flush()
    first = json.loads(live.stdout.readline())
    assert first["id"] == 99 and first["result"]["serverInfo"]["version"] == "0.11.0", first
    live.stdin.close()
    assert live.wait(timeout=10) == 0
finally:
    if live.poll() is None:
        live.kill()

reqs = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2026-07-28"}},
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "yara_scan", "arguments": {"path": SAMPLE, "format": "json"}}},
    {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "yara_meta", "arguments": {"path": SAMPLE}}},
    {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "yara_rules", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "yara_tags", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "yara_explain_rule", "arguments": {"rule_id": "BYARA-056"}}},
    {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "yara_verify_models", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "yara_sarif", "arguments": {"path": SAMPLE}}},
    {"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "yara_scan", "arguments": {"path": SAMPLE, "format": "html"}}},
    {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "yara_nope", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 11, "method": "nope/method"},
    {"jsonrpc": "2.0", "id": 12},
]

payload = "\n".join(json.dumps(r) for r in reqs) + "\n{bad json\n"
proc = subprocess.run([BIN, "mcp"], input=payload, text=True, capture_output=True, check=True)
msgs = [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()]
by_id = {m.get("id"): m for m in msgs}

assert len(msgs) == 14, f"expected 14 responses, got {len(msgs)}: {msgs}"
assert by_id[1]["result"]["serverInfo"]["name"] == "blood-yara"
assert by_id[1]["result"]["serverInfo"]["version"] == "0.11.0"
assert len(by_id[2]["result"]["tools"]) == 7
rep = json.loads(by_id[3]["result"]["content"][0]["text"])
assert rep["schema"] == "blood-yara-report/v1"
assert len(rep["matches"]) >= 1
meta = json.loads(by_id[4]["result"]["content"][0]["text"])
assert "sha256_16" in meta
rules = json.loads(by_id[5]["result"]["content"][0]["text"])
assert len(rules["rules"]) == 56
tags = json.loads(by_id[6]["result"]["content"][0]["text"])
assert len(tags["tags"]) >= 5
assert "BYARA-056" in by_id[7]["result"]["content"][0]["text"]
assert by_id[1]["result"]["protocolVersion"] == "2026-07-28"
vm = json.loads(by_id[8]["result"]["content"][0]["text"])
assert vm["ok"] is True
assert all(m["mutant_caught"] is True for m in vm["models"])
sarif = json.loads(by_id[9]["result"]["content"][0]["text"])
assert sarif["version"] == "2.1.0"
assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
assert all(len(r["properties"]["tags"]) > 0 for r in sarif["runs"][0]["tool"]["driver"]["rules"])
html_out = by_id[13]["result"]["content"][0]["text"]
assert "default-src 'none'; style-src 'unsafe-inline';" in html_out and "<svg" in html_out and "sliding-window entropy profile" in html_out and "<script" not in html_out
assert by_id[10]["error"]["code"] == -32602
assert by_id[11]["error"]["code"] == -32601
assert by_id[12]["error"]["code"] == -32600
assert sum(1 for m in msgs if m.get("id") is None and m.get("error", {}).get("code") == -32700) == 1
print("MCP STDIO SUITE PASSED: 15/15 checks (streaming stdio, 7 tools, html dossier, errors -32600/-32601/-32602/-32700)")
