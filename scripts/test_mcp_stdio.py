#!/usr/bin/env python3
"""End-to-end stdio MCP protocol test for blood-yara (8 tools + error codes)."""
import json
import subprocess
import sys
import tempfile

BIN = sys.argv[1]
SAMPLE = sys.argv[2]

b_tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
b_tmp.write(json.dumps({"schema": "blood-yara-report/v1", "source": "a.bin", "meta": {"rwx_sections": 0, "high_entropy_sections": 0}, "matches": []}))
b_tmp.close()
h_tmp = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
h_tmp.write(json.dumps({"schema": "blood-yara-report/v1", "source": "b.bin", "meta": {"rwx_sections": 1, "high_entropy_sections": 0}, "matches": [{"rule_id": "BYARA-056", "rule_name": "Ldr<script>", "severity": "critical"}]}))
h_tmp.close()
BASE_JSON, HEAD_JSON = b_tmp.name, h_tmp.name

live = subprocess.Popen([BIN, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
try:
    live.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 99, "method": "initialize", "params": {"protocolVersion": "2026-07-28"}}) + "\n")
    live.stdin.flush()
    first = json.loads(live.stdout.readline())
    assert first["id"] == 99 and first["result"]["serverInfo"]["version"] == "0.14.0", first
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
    {"jsonrpc": "2.0", "id": 15, "method": "tools/call", "params": {"name": "yara_scan", "arguments": {"path": SAMPLE, "format": "intoto"}}},
    {"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": {"name": "yara_diff", "arguments": {"base_path": BASE_JSON, "head_path": HEAD_JSON, "format": "svg"}}},
    {"jsonrpc": "2.0", "id": 16, "method": "tools/call", "params": {"name": "yara_diff", "arguments": {"base_path": BASE_JSON, "head_path": HEAD_JSON, "format": "intoto"}}},
    {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "yara_nope", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 11, "method": "nope/method"},
    {"jsonrpc": "2.0", "id": 12},
]

payload = "\n".join(json.dumps(r) for r in reqs) + "\n{bad json\n"
proc = subprocess.run([BIN, "mcp"], input=payload, text=True, capture_output=True, check=True)
msgs = [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()]
by_id = {m.get("id"): m for m in msgs}

assert len(msgs) == 17, f"expected 17 responses, got {len(msgs)}: {msgs}"
assert by_id[1]["result"]["serverInfo"]["name"] == "blood-yara"
assert by_id[1]["result"]["serverInfo"]["version"] == "0.14.0"
assert len(by_id[2]["result"]["tools"]) == 8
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
diff_svg = by_id[14]["result"]["content"][0]["text"]
assert "<svg" in diff_svg and 'data-verdict="regressed"' in diff_svg and "<script" not in diff_svg and "&lt;script&gt;" in diff_svg and "RWX sections increased" in diff_svg
it_rep = json.loads(by_id[15]["result"]["content"][0]["text"])
assert it_rep["_type"] == "https://in-toto.io/Statement/v1" and it_rep["predicateType"].endswith("/yara-report/v1")
assert len(it_rep["subject"][0]["digest"]["sha256"]) == 64
it_diff = json.loads(by_id[16]["result"]["content"][0]["text"])
assert it_diff["_type"] == "https://in-toto.io/Statement/v1" and it_diff["predicateType"].endswith("/yara-diff/v1")
assert len(it_diff["subject"][0]["digest"]["sha256"]) == 64 and it_diff["predicate"]["headRwx"] == 1
assert by_id[10]["error"]["code"] == -32602
assert by_id[11]["error"]["code"] == -32601
assert by_id[12]["error"]["code"] == -32600
assert sum(1 for m in msgs if m.get("id") is None and m.get("error", {}).get("code") == -32700) == 1
print("MCP STDIO SUITE PASSED: 19/19 checks (streaming stdio, 8 tools, yara_diff svg+intoto, report intoto, html dossier, errors -32600/-32601/-32602/-32700)")
