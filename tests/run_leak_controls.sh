#!/usr/bin/env bash
# Compile-time negative-control capability leak tests for blood-yara.
set -euo pipefail
export PATH="$HOME/.blood/bin:$PATH"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

run_case() {
  local name="$1"
  local caps="$2"
  local body="$3"
  local expect_pat="$4"
  local dir="$TMP/$name"
  mkdir -p "$dir"
  cat > "$dir/package.blood" <<EOF
Package {
    name: "$name"
    entry: "main"
    caps: [$caps]
    test_caps: [$caps]
}
EOF
  cat > "$dir/main.blood" <<EOF
$body
EOF
  set +e
  local out
  out=$(cd "$dir" && blood check --json 2>&1)
  local rc=$?
  set -e
  if [ "$rc" -eq 0 ]; then
    echo "FAIL [$name]: expected compiler rejection, but blood check exited 0" >&2
    exit 1
  fi
  if ! echo "$out" | grep -q "$expect_pat"; then
    echo "FAIL [$name]: expected '$expect_pat' in diagnostics, got: $out" >&2
    exit 1
  fi
  if echo "$out" | grep -qE "no_project|syntax_error"; then
    echo "FAIL [$name]: hit setup/syntax error instead of capability gate: $out" >&2
    exit 1
  fi
  echo "PASS [$name]: rejected with $expect_pat"
}

run_case "core_fs" "" 'pub fn main() -> u8 needs { std.sys.Fs } { 0u8 }' "service_wiring"
run_case "core_net" "" 'pub fn main() -> u8 needs { std.sys.Net } { 0u8 }' "service_wiring"
run_case "core_proc" "" 'pub fn main() -> u8 needs { std.sys.Process } { 0u8 }' "service_wiring"
run_case "core_env" "" 'pub fn main() -> u8 needs { std.sys.Env } { 0u8 }' "service_wiring"
run_case "core_stdio" "" 'pub fn main() -> u8 needs { std.sys.Stdio } { 0u8 }' "service_wiring"
run_case "cli_net" ".Fs, .Stdio, .Env" 'pub fn main() -> u8 needs { std.sys.Net } { 0u8 }' "service_wiring"
run_case "cli_proc" ".Fs, .Stdio, .Env" 'pub fn main() -> u8 needs { std.sys.Process } { 0u8 }' "service_wiring"
run_case "cli_clock" ".Fs, .Stdio, .Env" 'pub fn main() -> u8 needs { std.sys.Clock } { 0u8 }' "service_wiring"
run_case "cli_random" ".Fs, .Stdio, .Env" 'pub fn main() -> u8 needs { std.sys.Random } { 0u8 }' "service_wiring"

echo "ALL 9 LEAK CONTROLS PASSED"
