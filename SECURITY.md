# Security Policy

## Architecture & Isolation Guarantees

`blood-yara` scans untrusted binaries, scripts, PDFs, and custom `.yar` rulesets in pure Blood (`0.0.29`):

- **`core/` and `wasm/` declare `deps: []`, `caps: []`:** zero filesystem, network, process, environment, clock, random source, or native FFI calls.
- **`cli/` declares `caps: [.Fs, .Stdio, .Env]`** (`.Env` solely for `std.os.args()`), verified by 9 compile-time negative-control packages (`tests/run_leak_controls.sh`).
- **Zero-import WebAssembly:** `blood-yara.wasm` exposes `byara_scan` with `0` host imports.
- **ReDoS & parser DoS defenses:** linear-time Thompson NFA regex matcher (CWE-1333 immune), bounded hex jump ranges (`<= 256`), bounded hex token count (`<= 128`), bounded hex backtracking budget, bounds-checked PE/ELF/Mach-O section walkers, and keyed `std.SecureMap` tag indexing.
- **Secret redaction:** matches carrying the `secret` tag redact matched previews (`[REDACTED]`).

> **Note:** Blood `0.0.29` is pre-alpha. The SHA-256 prefix computed by `core/format_entropy.blood` is an integrity/triage digest, not for secret cryptography.

## Reporting Vulnerabilities

Report security issues privately via GitHub Private Vulnerability Reporting on `h4-labs/blood-yara`.
