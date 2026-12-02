rule AutoTriage_4cb6ed1cec23d867519052a90c1518f96bffa6ce
{
    meta:
        author = "Automated Binary IR Triage Agent v2"
        date = "2026-12-02"
        sha256 = "4cb6ed1cec23d867519052a90c1518f96bffa6ce1a7dd2f418dd90e51de615e0"
        verdict = "MALICIOUS"
    strings:
        $str_0 = "RRRh80" ascii wide
        $str_1 = "FindResourceA" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 7905284 and 2 of ($str_*)
}
