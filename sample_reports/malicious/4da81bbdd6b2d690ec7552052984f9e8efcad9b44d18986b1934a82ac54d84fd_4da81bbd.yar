rule AutoTriage_4da81bbdd6b2d690ec7552052984f9e8efcad9b4
{
    meta:
        author = "Automated Binary IR Triage Agent v2"
        date = "2026-12-02"
        sha256 = "4da81bbdd6b2d690ec7552052984f9e8efcad9b44d18986b1934a82ac54d84fd"
        verdict = "MALICIOUS"
    strings:
        $str_0 = "AWAVVWSH" ascii wide
        $str_1 = "[_^A^A_" ascii wide
        $str_2 = "EW*FH;" ascii wide
        $str_3 = "MB`(I9" ascii wide
        $str_4 = "AWAVAUATVWUSH" ascii wide
        $str_5 = "zT{wD+" ascii wide
        $str_6 = "[]_^A\\A]A^A_" ascii wide
        $str_7 = "+t$@E1" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 1388800 and 2 of ($str_*)
}
