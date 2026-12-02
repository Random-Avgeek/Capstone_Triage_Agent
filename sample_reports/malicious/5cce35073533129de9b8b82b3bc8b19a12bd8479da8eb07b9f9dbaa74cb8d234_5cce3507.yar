rule AutoTriage_5cce35073533129de9b8b82b3bc8b19a12bd8479
{
    meta:
        author = "Automated Binary IR Triage Agent v2"
        date = "2026-12-02"
        sha256 = "5cce35073533129de9b8b82b3bc8b19a12bd8479da8eb07b9f9dbaa74cb8d234"
        verdict = "MALICIOUS"
    strings:
        $str_0 = "=6U~Y87" ascii wide
        $str_1 = "A'Y\":Y" ascii wide
        $str_2 = "`.xdata" ascii wide
        $str_3 = "@.00cfg" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 8574208 and 2 of ($str_*)
}
