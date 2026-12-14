rule Martyrdom_Demo : malware training {
  meta:
    description = "Martyrdom YARA analyzer fixture"
    author = "Martyrdom"
    severity = "high"
    notable = true
  strings:
    $text = "MARTYRDOM_YARA_FIXTURE" ascii
    $hex = { 59 41 52 41 2D 58 }
  condition:
    any of them
}
