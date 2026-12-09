rule AutoTriage_NuGet_Configuration_83497657_83497657
{
    meta:
        author = "Automated Binary IR Triage Agent v3"
        date = "2026-12-08"
        sha256 = "834976570610bd599f538796825d144490615760a0056dee1c45398b5e0cd7dd"
        verdict = "MALICIOUS"
    strings:
        $str_0 = "6hM.97" ascii wide
        $str_1 = "/i7-/y7" ascii wide
        $str_2 = "4m>-4}>" ascii wide
        $str_3 = "Pm>]H>8u>" ascii wide
        $str_4 = "D:\\a\\_work\\1\\s\\artifacts\\NuGet.Configuration\\obj" ascii wide
        $str_5 = "\\release\\netstandard2.0\\NuGet.Configuration.pdb" ascii wide
        $str_6 = "RSDS3=" ascii wide
        $str_7 = "NuGet.Configuration.ni.pdb" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 652708 and 2 of ($str_*)
}

rule AutoTriage__Ra_cbf3f89f_cbf3f89f
{
    meta:
        author = "Automated Binary IR Triage Agent v3"
        date = "2026-12-08"
        sha256 = "cbf3f89f0166b588e903f4283d4824bbeaaeb66ec5910fa2eebe035b39024e0b"
        verdict = "MALICIOUS"
    strings:
        $str_0 = "@.buildid5" ascii wide
        $str_1 = "@.xdata" ascii wide
        $str_2 = "AUATUWVSH" ascii wide
        $str_3 = "[^_]A\\A]" ascii wide
        $str_4 = "D$ _L9" ascii wide
        $str_5 = "AWAVAUATUWVSH" ascii wide
        $str_6 = "L;t$Xt:I" ascii wide
        $str_7 = "x[^_]A\\A]A^A_" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 563585 and 2 of ($str_*)
}
