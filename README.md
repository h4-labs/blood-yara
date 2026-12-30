# blood-yara

Zero-authority YARA-subset scanner, bounded hex/Thompson-NFA pattern engine, binary format/entropy analyzer, MITRE ATT&CK tag filter, MCP server, and offline zero-import WebAssembly workbench written in pure **Blood `0.0.27`**.

- **Core isolation:** `core/` and `wasm/` declare `deps: []`, `caps: []`, `test_caps: []`.
- **Minimal CLI authority:** `cli/` declares `caps: [.Fs, .Stdio, .Env]` — zero `.Net`, zero `.Process`, zero `allow_ffi`.
- **Zero-import WASM32:** [Live offline workbench](https://h4-labs.github.io/blood-yara/) — zero bytes leave your browser.

## Capabilities

- **Pattern engine:** ASCII, UTF-16LE `wide`, `nocase`, `fullword`, single-byte `xor` brute scan, hex patterns with `??`, half-nibbles (`4?`), bounded jumps (`[min-max]`, max `256`), and linear-time Thompson NFA regexes (`CWE-1333` ReDoS-proof).
- **16 built-in MITRE-tagged rules (`BYARA-001..016`):** PE process-injection triad, UPX packer, high-entropy packed PE, PowerShell download cradle, LSASS credential dumpers, PHP/JSP webshells, ransomware backup destruction, embedded PEM private keys (redacted previews), PDF `/JavaScript`/`/OpenAction`, ELF `ld.so.preload`/anti-debug, XOR PE stubs, reflective DLL markers, reverse shells, x86 shellcode, macOS persistence, and LOLBin downloaders.
- **Custom `.yar` loader:** supports `rule Name : tag1 tag2 { meta: ... strings: ... condition: ... }` with `1/2/3/any/all of them`.
- **Tag & severity filtering:** `blood-yara tags [--format json]`, `--tag <TAG>`, `--min-severity <LVL>`, and SARIF 2.1.0 `properties.tags`.
- **Format & entropy inspection:** PE/ELF/Mach-O/PDF/ZIP/script magic, 32/64-bit arch, section count & high-entropy section detection, and SHA-256 16-hex prefix.
- **Outputs:** `summary`, `json`, `sarif` (2.1.0), and `csv` (CWE-1236 formula-injection safe).
- **MCP server:** `blood-yara mcp` exposes 7 read-only stdio tools (`yara_scan`, `yara_meta`, `yara_rules`, `yara_tags`, `yara_explain_rule`, `yara_verify_models`, `yara_sarif`).
- **Exhaustive invariant checks:** `blood-yara verify-models` validates hex jump bounds, regex state ceilings, and section-walker bounds with mutant-kill verification.

## Quick Start

```bash
blood-yara scan sample.bin --format summary
blood-yara scan sample.bin --rules custom.yar --tag attack.t1055 --min-severity high --format sarif
blood-yara tags --format json
blood-yara verify-models
blood-yara mcp
```

## Build & Verify

```bash
blood check --all-errors
blood lint
blood test
blood test --seeds 50
blood test --fuzz 2s
bash tests/run_leak_controls.sh
blood build main --release -o blood-yara
(cd wasm && blood build --target wasm32-unknown-unknown --emit cdylib -o ../web/blood-yara.wasm)
```

## License

Apache-2.0. See [LICENSE](LICENSE) and [SECURITY.md](SECURITY.md).
