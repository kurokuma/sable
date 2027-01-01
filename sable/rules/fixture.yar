// fixture専用。実在の脅威を表すものではない。
rule SABLE_Fixture_Marker
{
    meta:
        description = "F01の固有marker"
        fixture = true
    strings:
        $marker = "SABLE_FIXTURE_YARA_MARKER_7f3a91" ascii
    condition:
        uint16(0) == 0x5A4D and $marker
}

rule SABLE_Fixture_Config
{
    meta:
        description = "F03の架空Config"
        fixture = true
    strings:
        $marker = "SAFE_FIXTURE_CONFIG_V1" ascii
    condition:
        $marker
}

rule SABLE_Fixture_Point
{
    meta:
        description = "F13が観測点へ渡す固定のデータ"
        fixture = true
    strings:
        $marker = "SABLE_F13_POINT_MARKER_5c20d8" ascii
    condition:
        $marker
}
