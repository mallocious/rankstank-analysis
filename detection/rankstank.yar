/*
    RankStank: the macOS trojan from the March 2023 3CX Desktop App supply-chain attack
    (also called SmoothOperator).

    Indicators come from two places that agree with each other:
      - the strings Apple's own remover (XProtectRemediatorRankStank) looks for, recovered by
        static analysis of that binary
      - public reports by Objective-See, the UK NCSC and Jamf

    Tested on harmless stand-in files and for false positives only. No real sample was used.

    License: MIT. https://github.com/mallocious/rankstank-analysis
*/

rule RankStank_3CX_MachO
{
    meta:
        description = "Trojanized libffmpeg.dylib or UpdateAgent payload from the 2023 3CX supply-chain attack (macOS)"
        author      = "mallocious"
        date        = "2026-12-08"
        reference   = "https://github.com/mallocious/rankstank-analysis"
        family      = "RankStank / SmoothOperator"

    strings:
        // Function the attackers added to libffmpeg.dylib; it starts the malicious thread.
        $entry   = "_run_avcodec" ascii

        // Files the malware keeps in ~/Library/Application Support/3CX Desktop App/
        $storage = "%s/.main_storage" ascii
        $agent   = "%s/UpdateAgent" ascii
        $lock    = ".session-lock" ascii

        // x86-64 string decryption: xor byte ptr [rsp+rax+disp32], 0x7a
        $xor7a   = { 80 B4 04 ?? ?? 00 00 7A }

    condition:
        ( uint32(0) == 0xfeedfacf or      // 64-bit Mach-O
          uint32(0) == 0xbebafeca or      // universal Mach-O
          uint32(0) == 0xbfbafeca ) and   // universal Mach-O, 64-bit header
        filesize < 100MB and
        2 of them
}

rule RankStank_3CX_MachO_XorStrings
{
    meta:
        description = "Mach-O holding the RankStank file names XOR-encoded with 0x7a, the key public reports give for this trojan"
        author      = "mallocious"
        date        = "2026-12-08"
        reference   = "https://github.com/mallocious/rankstank-analysis"
        family      = "RankStank / SmoothOperator"
        note        = "Inferred from public reports, not from Apple's rule. Lower confidence."

    strings:
        $storage = "%s/.main_storage" xor(0x7a)
        $agent   = "%s/UpdateAgent" xor(0x7a)
        $lock    = ".session-lock" xor(0x7a)
        $app     = "3CX Desktop App" xor(0x7a)

    condition:
        ( uint32(0) == 0xfeedfacf or uint32(0) == 0xbebafeca or uint32(0) == 0xbfbafeca ) and
        filesize < 100MB and
        2 of them
}
