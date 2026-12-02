rule AutoTriage_4d67730ac2a5bab786def9d870d6a960e0eec9e0
{
    meta:
        author = "Automated Binary IR Triage Agent v2"
        date = "2026-12-02"
        sha256 = "4d67730ac2a5bab786def9d870d6a960e0eec9e06461e8a9725e8d511e2472cb"
        verdict = "MALICIOUS"
    strings:
        $sha_hint = "4d67730ac2a5bab7" ascii
    condition:
        uint16(0) == 0x5A4D and filesize == 5802496
}
