/*
 * Auto-Generated Triage Remediation Rule
 * Target Hash: 58898bd42c5bd3bf9b1389f0eee5b39cd59180e8370eb9ea838a0b327bd6fe47
 */
rule AutoTriage_Lab01_01_bin
{
    meta:
        description = "Automated defense signature generated for Lab01-01.bin"
        sha256 = "58898bd42c5bd3bf9b1389f0eee5b39cd59180e8370eb9ea838a0b327bd6fe47"
        author = "Capstone Triage Agent"
        threat_level = "High"

    strings:
        $str_0 = "program" ascii wide
        $str_1 = "cannot" ascii wide
        $str_2 = ".rdata" ascii wide
        $str_3 = "CloseHandle" ascii wide
        $str_4 = "UnmapViewOfFile" ascii wide
        $str_5 = "IsBadReadPtr" ascii wide
        $str_6 = "MapViewOfFile" ascii wide
        $str_7 = "CreateFileMappingA" ascii wide

    condition:
        uint16(0) == 0x5A4D and filesize < 24576 and 2 of ($str_*)
}
