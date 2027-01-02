# blood-yara

**Scan files and binaries with a ReDoS-proof YARA-subset engine, RWX/entropy triage, and temporal diffs in pure Blood — CLI, MCP, or zero-upload browser studio.**

Zero dependencies, pure Blood `0.0.30`, linear-time Thompson NFA regexes (`CWE-1333` safe).

**[Open Browser Studio](https://h4-labs.github.io/blood-yara/)** · **[Releases](https://github.com/h4-labs/blood-yara/releases/latest)**

![blood-yara browser studio scanning synthetic PE64 RWX binary offline](docs/studio.png)

## Install in 10 Seconds

```bash
# Linux (x86_64 / arm64, SHA-256 verified)
curl -fsSL https://raw.githubusercontent.com/h4-labs/blood-yara/main/install.sh | sh

# Homebrew (Linux x86_64 / arm64)
brew install h4-labs/tap/blood-yara

# Or build from source with Blood 0.0.30
(cd cli && blood build --release -o ../blood-yara)
```

## Quick Start

```bash
blood-yara scan ./sample.bin
blood-yara scan-dir ./drop --rules custom.yar --format sarif --fail-on high
blood-yara diff old.elf new.elf --format svg > delta.svg
blood-yara mcp                                # 8-tool read-only stdio MCP server
```

## What It Does

- **Pattern Engine:** ASCII, UTF-16LE `wide`, `nocase`, `fullword`, single-byte `xor`, bounded hex wildcards/half-nibbles/jumps (`<= 256`), and linear-time Thompson NFA regexes.
- **Built-in Coverage:** `56` MITRE-tagged rules (`BYARA-001..056`) plus PE/ELF RWX section detection (`BYARA-RWX-001`) and packed-binary entropy triage (`BYARA-ENTROPY-001`), with PEM/token previews redacted.
- **Custom Rules & CI:** supports custom `.yar` files (`and`/`or`/`and not`/`none of them`), `scan-dir` with `--fail-on` exit gating (`rc=3`), temporal diff Delta SVG, SARIF 2.1.0, JUnit XML, formula-safe CSV, and `in-toto` Statement v1.
- **Isolated Core:** `core/` and `wasm/` declare `caps: []` and `deps: []`, enforced by the Blood compiler.

## Limitations

- Implements a fast, bounded YARA subset rather than full libyara/YARA-X modules (`pe.*`, `elf.*`, `math.*`, complex loops).
- Prebuilt release archives target Linux `x86_64` and `arm64` (build from source with Blood `0.0.30` on macOS/Windows, or use the browser studio).
- Blood's `std.crypto` is pre-alpha and unaudited; SHA-256 digests are used for integrity checks only.

## License

Apache-2.0
