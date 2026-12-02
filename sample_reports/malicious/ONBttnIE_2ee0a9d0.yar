rule AutoTriage_ONBttnIE_2ee0a9d0
{
    meta:
        author = "Automated Binary IR Triage Agent v2"
        date = "2026-12-02"
        sha256 = "2ee0a9d07d11534b37a6f801dbd9c2c962d8f154eb3f9f1a2a0e40207229aa01"
        verdict = "MALICIOUS"
    strings:
        $str_0 = "L$ ATAVH" ascii wide
        $str_1 = "|$ t]A" ascii wide
        $str_2 = "H9O(uQH" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 1209688 and 2 of ($str_*)
}
