#!/usr/bin/env python3
"""Generate a benign synthetic PE test sample containing harmless signature strings."""
import struct
import sys

out = sys.argv[1] if len(sys.argv) > 1 else "/tmp/sample.bin"
buf = bytearray(b"MZ" + b"\x00" * 58 + struct.pack("<I", 0x40))
buf += b"PE\x00\x00" + struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
buf += b"\x00" * 0xF0
buf += b".text".ljust(40, b"\x00")
buf += (
    b"VirtualAllocEx WriteProcessMemory CreateRemoteThread "
    b"PowerShell DownloadString FromBase64String "
    b"vssadmin.exe delete shadows /all "
    b"-----BEGIN RSA PRIVATE KEY-----\nTEST_PLACEHOLDER_NOT_A_KEY\n"
    + b"\x90" * 8 + b"\xE8\x00\x00\x00\x00"
)
with open(out, "wb") as f:
    f.write(buf)
print(f"Wrote {len(buf)} bytes to {out}")
