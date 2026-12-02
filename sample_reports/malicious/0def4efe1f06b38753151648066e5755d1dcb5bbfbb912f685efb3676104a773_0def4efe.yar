rule AutoTriage_0def4efe1f06b38753151648066e5755d1dcb5bb
{
    meta:
        author = "Automated Binary IR Triage Agent v2"
        date = "2026-12-02"
        sha256 = "0def4efe1f06b38753151648066e5755d1dcb5bbfbb912f685efb3676104a773"
        verdict = "MALICIOUS"
    strings:
        $str_0 = "`.gfids" ascii wide
        $str_1 = "@.00cfg" ascii wide
        $str_2 = ".voltbl" ascii wide
        $str_3 = "B.gehcont" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 8054272 and 2 of ($str_*)
}
