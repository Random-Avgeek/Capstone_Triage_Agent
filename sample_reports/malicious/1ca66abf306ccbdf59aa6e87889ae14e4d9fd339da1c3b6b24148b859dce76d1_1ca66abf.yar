rule AutoTriage_1ca66abf306ccbdf59aa6e87889ae14e4d9fd339
{
    meta:
        author = "Automated Binary IR Triage Agent v2"
        date = "2026-12-02"
        sha256 = "1ca66abf306ccbdf59aa6e87889ae14e4d9fd339da1c3b6b24148b859dce76d1"
        verdict = "MALICIOUS"
    strings:
        $str_0 = "Z8H_b7" ascii wide
        $str_1 = "`.retplneP" ascii wide
        $str_2 = "@.gehcont" ascii wide
        $str_3 = "@.xdata" ascii wide
        $str_4 = "B.sxdata" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 8055808 and 2 of ($str_*)
}
