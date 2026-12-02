rule AutoTriage_2acf55e0bf1a7d915df58c6d1dfb7253e450a757
{
    meta:
        author = "Automated Binary IR Triage Agent v2"
        date = "2026-12-02"
        sha256 = "2acf55e0bf1a7d915df58c6d1dfb7253e450a7573badad8f8a8b8ea590d8ae17"
        verdict = "MALICIOUS"
    strings:
        $str_0 = "`.voltbl" ascii wide
        $str_1 = "@.debug" ascii wide
        $str_2 = "Byqexfa" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 8057344 and 2 of ($str_*)
}
