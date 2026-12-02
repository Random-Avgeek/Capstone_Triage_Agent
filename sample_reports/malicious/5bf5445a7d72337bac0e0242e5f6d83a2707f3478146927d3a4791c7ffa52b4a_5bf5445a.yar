rule AutoTriage_5bf5445a7d72337bac0e0242e5f6d83a2707f347
{
    meta:
        author = "Automated Binary IR Triage Agent v2"
        date = "2026-12-02"
        sha256 = "5bf5445a7d72337bac0e0242e5f6d83a2707f3478146927d3a4791c7ffa52b4a"
        verdict = "MALICIOUS"
    strings:
        $str_0 = "/4%D/4%D/4%D4" ascii wide
        $str_1 = "D|4%D4" ascii wide
        $str_2 = "D&4%D&L" ascii wide
        $str_3 = "D,4%D/4$D" ascii wide
        $str_4 = "D84%D4" ascii wide
        $str_5 = "D.4%D4" ascii wide
        $str_6 = "D.4%DRich/4%D" ascii wide
        $str_7 = "D$HD9T$\\" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 74752 and 2 of ($str_*)
}
