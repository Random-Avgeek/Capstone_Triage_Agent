rule AutoTriage_0a10f7999392abaaa987154ab4b0efa23ae81f80
{
    meta:
        author = "Automated Binary IR Triage Agent v2"
        date = "2026-12-02"
        sha256 = "0a10f7999392abaaa987154ab4b0efa23ae81f80c2bc24a30ae200e39753af37"
        verdict = "MALICIOUS"
    strings:
        $str_0 = "UB'G{)" ascii wide
        $str_1 = "`.edata" ascii wide
        $str_2 = "@.voltbl" ascii wide
        $str_3 = "B.00cfg" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 9352960 and 2 of ($str_*)
}
