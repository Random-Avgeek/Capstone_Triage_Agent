rule AutoTriage_0a3c1d6736893714d0e5552795fb8ba0_0a3c1d67
{
    meta:
        author = "Automated Binary IR Triage Agent v3"
        date = "2026-12-11"
        sha256 = "0a3c1d6736893714d0e5552795fb8ba026ba2bd3f5e34afd975b9d463c1e46fe"
        verdict = "MALICIOUS"
    strings:
        $str_0 = "PWSVh@" ascii wide
        $str_1 = "v#VhL2@" ascii wide
        $str_2 = "SUVWj 3" ascii wide
        $str_3 = "D$8PUhd" ascii wide
        $str_4 = "D$,9-l" ascii wide
        $str_5 = "[j0Xjxf" ascii wide
        $str_6 = "\\u!f9O" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 683060 and 2 of ($str_*)
}
