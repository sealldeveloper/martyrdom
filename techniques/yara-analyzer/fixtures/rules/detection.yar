rule Postmortem_Demo : malware training {
  meta:
    description = "Postmortem YARA analyzer fixture"
    author = "Postmortem"
    severity = "high"
    notable = true
  strings:
    $text = "POSTMORTEM_YARA_FIXTURE" ascii
    $hex = { 59 41 52 41 2D 58 }
  condition:
    any of them
}
