rule FS_Demo_MZ_Header
{
    meta:
        author = "Forensic Studio demo"
        description = "Any mapped page starting with an MZ header"
    strings:
        $mz = { 4D 5A }
    condition:
        $mz at 0
}

rule FS_Demo_PowerShell
{
    meta:
        author = "Forensic Studio demo"
        description = "PowerShell command line fragments in memory"
    strings:
        $a = "powershell" nocase ascii wide
        $b = "-enc " nocase ascii wide
    condition:
        any of them
}
