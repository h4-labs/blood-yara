# blood-yara

Zero-authority YARA-subset scanner, bounded hex/Thompson-NFA pattern engine, binary format/entropy analyzer, MITRE ATT&CK tag filter, MCP server, and offline zero-import WebAssembly workbench written in pure **Blood `0.0.29`**.

- **Core isolation:** `core/` and `wasm/` declare `deps: []`, `caps: []`, `test_caps: []`.
- **Minimal CLI authority:** `cli/` declares `caps: [.Fs, .Stdio, .Env]` — zero `.Net`, zero `.Process`, zero `allow_ffi`.
- **Zero-import WASM32:** [Live offline workbench](https://h4-labs.github.io/blood-yara/) (`289,347 B` raw, SHA-256 `89278fb4f38ba77e7d7792d7b5d7ecf2034f4c324ce57867fa31ba3abf96b5f4`) — zero bytes leave your browser, built-in zero-script SVG HTML dossier export.

## Capabilities

- **Pattern engine:** ASCII, UTF-16LE `wide`, `nocase`, `fullword`, single-byte `xor` brute scan, hex patterns with `??`, half-nibbles (`4?`), bounded jumps (`[min-max]`, max `256`), and linear-time Thompson NFA regexes (`CWE-1333` ReDoS-proof).
- **52 built-in MITRE-tagged rules (`BYARA-001..052`) + packed-executable entropy heuristic (`BYARA-ENTROPY-001`):** PE process-injection triad, UPX packer, high-entropy packed PE/ELF/Mach-O heuristic (`H >= 7.2` or `>= 1` high-entropy section), PowerShell download cradle, LSASS credential dumpers, PHP/JSP webshells, ransomware backup destruction, embedded PEM private keys (redacted previews), PDF `/JavaScript`/`/OpenAction`, ELF `ld.so.preload`/anti-debug, XOR PE stubs, reflective DLL markers, reverse shells, x86 shellcode, macOS persistence, LOLBin downloaders, Kerberoasting/Golden Ticket, cloud/VCS tokens (redacted), chisel/ligolo/sliver C2, schtasks/WMI persistence, Linux container escape, AMSI/ETW/Defender tamper, Office macros, pipe-to-shell cradles, Cobalt Strike beacon markers, SharpHound/BloodHound, Rubeus/Mimikatz extended markers, Impacket suite, Havoc/Mythic/BruteRatel C2, Linux eBPF/hook rootkits, cloud IMDS harvesting, SSH `authorized_keys` persistence, Sliver C2, anti-analysis, CI/CD secret exfil, K8s/etcd creds, `LD_PRELOAD`/`DYLD_INSERT_LIBRARIES` hijack, AI coding agent cred paths, reflective `.NET`, `.NET COR_PROFILER` hijack, user-mode ETW/AMSI patching, browser NativeMessaging persistence, browser credential stores, Windows named-pipe token impersonation, Linux `io_uring`/`memfd_create` fileless exec, GitHub Actions OIDC/runner token harvesting, WMI event-subscription persistence, WinRM/DCOM lateral execution, SAM/SECURITY/NTDS registry hive dumps, Kubernetes/Elasticsearch API exposure, and unsafe ELF RPATH/Mach-O linker-hijack markers.
- **Bounded directory scanning & CI gating:** `blood-yara scan-dir <DIR>` walks up to `4,096` files (depth `<= 12`, skipping symlinks) with `--tag`, `--min-severity`, and `--fail-on <LVL>` (exits `3` when a match meets or exceeds threshold).
- **Custom `.yar` loader:** supports `rule Name : tag1 tag2 { meta: ... strings: ... condition: ... }` with `1/2/3/4/any/all/none of them`, `$a and not $b`, `$a and $b`, and `$a or $b`.
- **Tag & severity filtering:** `blood-yara tags [--format json]`, `--tag <TAG>`, `--min-severity <LVL>`, and SARIF 2.1.0 `properties.tags`.
- **Format & entropy inspection:** PE/ELF/Mach-O/PDF/ZIP/script magic, 32/64-bit arch, section count & high-entropy section detection, and SHA-256 16-hex prefix.
- **Outputs:** `summary`, `json`, `sarif` (2.1.0), `csv` (CWE-1236 formula-injection safe), and `html` (standalone zero-script dossier with strict CSP, inline SVG severity bar chart + Shannon entropy gauge meter, and redacted match previews).
- **MCP server:** `blood-yara mcp` exposes 7 read-only stdio tools (`yara_scan`, `yara_meta`, `yara_rules`, `yara_tags`, `yara_explain_rule`, `yara_verify_models`, `yara_sarif`).
- **Exhaustive invariant checks:** `blood-yara verify-models` validates hex jump bounds, regex state ceilings, and section-walker bounds with mutant-kill verification.

## Quick Start

```bash
blood-yara scan sample.bin --format summary
blood-yara scan sample.bin --format html > dossier.html
blood-yara scan sample.bin --rules custom.yar --tag attack.t1055 --min-severity high --fail-on high --format sarif
blood-yara scan-dir ./samples --tag attack.t1055 --min-severity high --fail-on critical --format summary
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
