#!/usr/bin/env python3
"""Decode the hidden strings in Apple's XProtectRemediatorRankStank.

Read-only: it opens the file, XORs five byte ranges and prints the result. Nothing is run.

    python3 decode_strings.py
    python3 decode_strings.py /path/to/XProtectRemediatorRankStank

The addresses and the key are for one build (XProtect 171, SHA-256 below). Other builds will
have the strings somewhere else and possibly under another key.
"""
import hashlib
import struct
import sys

DEFAULT = ("/Library/Apple/System/Library/CoreServices/XProtect.app/"
           "Contents/MacOS/XProtectRemediatorRankStank")
KNOWN_SHA256 = "9652741bcdd11927024cdcdcc6502a1991021fd788a1abfec3a9c661aa6a1fe7"

# The key as the code uses it: the 64-bit constant 0x353a33383a323900, one byte per character,
# lowest byte first. The first byte is 0, so the first character of every string is not encoded.
KEY = struct.pack("<Q", 0x353A33383A323900)

# (what it is, address in the arm64 slice, length)
BLOBS = [
    ("library inside the 3CX app", 0x100099352, 0x78),
    ("leftover file 1",            0x1000993CA, 0x3C),
    ("leftover file 2",            0x100099406, 0x3A),
    ("YARA rule",                  0x100099440, 0x111),
    ("Spotlight query",            0x100099551, 0x28),
]

CPU_ARM64 = 0x0100000C
LC_SEGMENT_64 = 0x19


def arm64_slice(data):
    """Return the arm64 Mach-O from a universal file (or the file itself if it is thin)."""
    if data[:4] != b"\xca\xfe\xba\xbe":
        return data
    count = struct.unpack(">I", data[4:8])[0]
    for i in range(count):
        cputype, _, offset, size, _ = struct.unpack(">IIIII", data[8 + 20 * i:28 + 20 * i])
        if cputype == CPU_ARM64:
            return data[offset:offset + size]
    sys.exit("no arm64 slice in this file")


def segments(macho):
    """Yield (vmaddr, vmsize, fileoff) for every segment."""
    ncmds = struct.unpack("<I", macho[16:20])[0]
    pos = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack("<II", macho[pos:pos + 8])
        if cmd == LC_SEGMENT_64:
            vmaddr, vmsize, fileoff, _ = struct.unpack("<QQQQ", macho[pos + 24:pos + 56])
            yield vmaddr, vmsize, fileoff
        pos += cmdsize


def read_at(macho, address, length):
    for vmaddr, vmsize, fileoff in segments(macho):
        if vmaddr <= address < vmaddr + vmsize:
            start = fileoff + address - vmaddr
            return macho[start:start + length]
    sys.exit(f"address {address:#x} is not in any segment")


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT
    data = open(path, "rb").read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != KNOWN_SHA256:
        print(f"warning: this is a different build ({digest[:16]}...), the output may be garbage\n")
    macho = arm64_slice(data)
    for label, address, length in BLOBS:
        raw = read_at(macho, address, length)
        text = bytes(b ^ KEY[i % 8] for i, b in enumerate(raw)).rstrip(b"\0")
        print(f"--- {label} ({address:#x}, {length} bytes)")
        print(text.decode("utf-8", "replace").strip())
        print()


if __name__ == "__main__":
    main()
