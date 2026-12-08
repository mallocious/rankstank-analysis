# RankStank: what Apple's built-in remover looks for

Every Mac ships with XProtect Remediator, a set of small scanners that Apple runs in the
background to find and delete known malware. One of them, `XProtectRemediatorRankStank`, hunts
the trojan from the March 2023 **3CX Desktop App supply-chain attack** (also called
SmoothOperator), where the official installer of a business phone app was shipped with malware
inside.

Apple doesn't document what these scanners check, and the indicators are hidden inside the
binary. This repository is a static reverse-engineering analysis of that one scanner: how it
hides its strings, exactly what it looks for, and YARA rules and a checker built from the same
indicators. Nothing was run or patched, and no malware sample was used.

## The short version

The scanner looks for four things:

| # | Where | Condition |
|---|-------|-----------|
| 1 | `/Applications/3CX Desktop App.app/Contents/Frameworks/Electron Framework.framework/Versions/A/Libraries/libffmpeg.dylib` | only if the file matches Apple's YARA rule |
| 2 | any file Spotlight finds with the name `libffmpeg.dylib` | only if the file matches Apple's YARA rule |
| 3 | `~/Library/Application Support/3CX Desktop App/.main_storage` | exists |
| 4 | `~/Library/Application Support/3CX Desktop App/UpdateAgent` | exists |

`libffmpeg.dylib` is a normal part of every Electron app, which is why the trojan hid there and
why Apple checks the contents and not only the name. The other two are files the trojan creates:
`.main_storage` holds an ID for the victim, and `UpdateAgent` is the second-stage program that
steals data.

Apple's YARA rule fires when a file contains **any two** of these five indicators:

| Indicator | What it is |
|-----------|------------|
| `_run_avcodec` | the function the attackers added to the library; it starts the malicious thread |
| bytes `80 B4 04 ?? ?? 00 00 7A` | x86-64 machine code, `xor byte ptr [rsp+rax+N], 0x7a`: the loop that decrypts the trojan's own strings with the key `0x7a` |
| `%s/.main_storage` | format string for the victim-ID file |
| `%s/UpdateAgent` | format string for the second-stage payload |
| `.session-lock` | another file name the trojan uses |

All of this matches what researchers published in 2023 (see [Sources](#sources)): the XOR key
`0x7a`, the file names, and the fact that only the Intel half of the library was infected, which
is why the byte pattern is Intel code.

## Is my Mac affected?

```bash
bash detection/check_3cx.sh
```

It checks the same places as Apple's scanner and adds a version check of the installed 3CX app.
It only reads files and changes nothing. If `yara` is installed it uses the rules below;
otherwise it falls back to a simpler check for the plain-text strings.

Your Mac already runs Apple's scanner on its own, so for most people this is a second opinion.
It is more useful on Macs where XProtect is out of date, on backups and disk images, or for
scanning a folder of files:

```bash
bash detection/check_3cx.sh /path/to/folder
```

## YARA rules

[detection/rankstank.yar](detection/rankstank.yar)

| Rule | Matches | Tested against |
|------|---------|----------------|
| `RankStank_3CX_MachO` | a Mach-O with two or more of the five indicators above | stand-in only |
| `RankStank_3CX_MachO_XorStrings` | a Mach-O holding the same file names XOR-encoded with `0x7a` | stand-in only; lower confidence |

Differences from Apple's rule:

- Both rules require a Mach-O file. Apple's has no file-type check; it doesn't need one because
  the scanner only feeds it files named `libffmpeg.dylib`. A rule meant for scanning whole disks
  does, or it would match this README.
- The second rule is my addition. Public reports say the trojan keeps its strings XOR-encoded
  with `0x7a`, so it looks for the encoded form. It comes from those reports, not from Apple's
  rule.

**Tested on harmless stand-in files only.** I had no real sample: the rules are built from
Apple's indicators and public reports, and the stand-ins are small libraries I compiled with the
same strings in them. Treat a match as a strong reason to look closer, and a miss as no proof of
anything.

False positives: 0 matches over about 1.4 million files on the analysis Mac (applications, system
frameworks, `/usr`, `/Library` and a home folder), including five genuine `libffmpeg.dylib`
files from other Electron apps.

```bash
yara -r detection/rankstank.yar /Applications
```

## How the scanner works

File analysed: `/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS/XProtectRemediatorRankStank`
from XProtect 171, universal (x86_64 + arm64), arm64 half analysed,
SHA-256 `9652741bcdd11927024cdcdcc6502a1991021fd788a1abfec3a9c661aa6a1fe7`.
Addresses below are for that build. Function names are ones I gave them; Apple's symbols are
stripped.

### Almost all of it is shared code

The file is 2.2 MB and has about 4,950 functions, but the part specific to RankStank is tiny: one
Swift file (`RankStankPlugin/RankStankPlugin.swift`, per a leftover path string). The rest is
shared code:

- Apple's plugin framework (`XPPluginAPI`, `RemediationBuilder`), which handles files,
  processes, launch agents, Safari extensions, code signatures and reporting
- glue for YARA. The engine itself is a private system framework
  (`/System/Library/PrivateFrameworks/yara.framework`); the scanner compiles its rule with it
  at scan time
- a copy of libmagic, the library behind the `file` command

### The indicators are hidden with XOR

None of the paths or the YARA rule appear when you run `strings` on the file. They are stored
XOR-encoded and decoded when the program starts.

A static initialiser (`decrypt_strings_static_init`, 0x100001fb8) copies five blobs out of the
read-only data and XORs each one with a repeating 8-byte key:

```
key = 00 39 32 3a 38 33 3a 35        (the constant 0x353a33383a323900, low byte first)

for i in 0 ..< length:
    blob[i] ^= key[i % 8]
```

The first key byte is zero, so the first character of each string is stored as it is.

| Blob | Address | Length | Decodes to |
|------|---------|--------|------------|
| A | 0x100099352 | 120 | the `libffmpeg.dylib` path inside the 3CX app |
| B | 0x1000993ca | 60 | `~/Library/Application Support/3CX Desktop App/.main_storage` |
| C | 0x100099406 | 58 | `~/Library/Application Support/3CX Desktop App/UpdateAgent` |
| D | 0x100099440 | 273 | the YARA rule, named `macos_rankstank` |
| E | 0x100099551 | 40 | the Spotlight query `kMDItemDisplayName == 'libffmpeg.dylib'` |

This is light obfuscation, not encryption: the key sits right next to the data. The likely
reason is practical. A scanner that carried the trojan's strings in plain text would look like
the trojan to other security tools, and to itself.

You can check this on your own Mac. The script only reads the file:

```bash
python3 tools/decode_strings.py
```

### The remediator is four file conditions

`RankStankRemediator_build` (0x10007dbec) builds the list in the table at the top:

1. A file at fixed path A, with a YARA condition.
2. Files matching Spotlight query E, with the same YARA condition.
3. A file at path B (after `~` is expanded), with no further condition.
4. A file at path C, with no further condition.

The YARA condition (`yara_condition_macos_rankstank`, 0x10007d6e8) compiles rule D once and
reuses it. Conditions 3 and 4 pass an empty list of extra checks, so those files count as soon
as they exist.

What happens on a match is handled by the shared framework, which I did not trace. Its strings
(`PathDelete`, `Error deleting path:`, `FileRemediation`) say the file is deleted and the result
is reported.

## What this tells you

- **XProtect Remediator is cleanup for known campaigns.** This module knows one app, two file
  names and one small rule. It will find that 2023 trojan and nothing else. It is no substitute
  for general malware protection.
- **Fixed paths only cover the usual install.** Conditions 1, 3 and 4 use the standard
  locations. Condition 2 is the only one that follows the file elsewhere, and it relies on
  Spotlight's index.
- **The rule is reusable.** Two of five simple indicators is a rule anyone can run on backups,
  disk images or other machines, which is what the files in `detection/` are for.

## Limits

- No real RankStank sample was analysed or used for testing.
- Only the arm64 half of the scanner was analysed. I assume the Intel half does the same.
- The shared framework (how files are deleted, what is reported, when scans run) was not
  analysed.
- The key and addresses are for XProtect 171. Other versions will differ.

## Sources

- Objective-See, [Ironing out (the macOS) details of a Smooth Operator, part I](https://objective-see.org/blog/blog_0x73.html)
  and [part II](https://objective-see.org/blog/blog_0x74.html)
- UK NCSC, [Malware analysis report: Smooth Operator](https://www.ncsc.gov.uk/static-assets/documents/malware-analysis-reports/smooth-operator/NCSC_MAR-Smooth-Operator.pdf)
- Jamf, [3CX supply-chain attack](https://www.jamf.com/blog/3cx-supply-chain-attack/)
- Huntress, [3CX VoIP software compromise](https://huntress.com/blog/3cx-voip-software-compromise-supply-chain-threats)
  (list of affected versions)

## Related

- [macsploit-analysis](https://github.com/mallocious/macsploit-analysis): a Roblox exploit for
  macOS and how to detect it
- [amfid-analysis](https://github.com/mallocious/amfid-analysis): what macOS's code-signing
  daemon decides

## License

[MIT](LICENSE). See [NOTICE](NOTICE).
