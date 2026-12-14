rule Intentionally_Invalid {
  strings:
    $a = "this fixture proves syntax-error isolation"
  condition:
    $a and
}
