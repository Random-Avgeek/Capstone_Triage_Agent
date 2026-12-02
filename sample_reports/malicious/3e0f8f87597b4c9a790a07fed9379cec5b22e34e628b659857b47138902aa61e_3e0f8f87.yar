rule AutoTriage_3e0f8f87597b4c9a790a07fed9379cec5b22e34e
{
    meta:
        author = "Automated Binary IR Triage Agent v2"
        date = "2026-12-02"
        sha256 = "3e0f8f87597b4c9a790a07fed9379cec5b22e34e628b659857b47138902aa61e"
        verdict = "MALICIOUS"
    strings:
        $str_0 = ".fptable" ascii wide
        $str_1 = "@CPADinfo" ascii wide
        $str_2 = "@malloc_hp" ascii wide
        $str_3 = "AWAVAUATUWVSH" ascii wide
        $str_4 = "X[^_]A\\A]A^A_" ascii wide
        $str_5 = "8MZuCHcP<H" ascii wide
        $str_6 = "D$$3D$ H" ascii wide
        $str_7 = "D$$3D$ 5" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 40257136 and 2 of ($str_*)
}
