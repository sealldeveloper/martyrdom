# postmortem-uci

Independent, bounded UCI configuration grammar for the OpenWrt forensic technique.
It performs no filesystem operations, shell execution, environment expansion,
command substitution, authentication or network requests.

Supported grammar: config/option/list/package and their documented one-letter
forms; adjacent quoted/unquoted token fragments; single/double quoting; escaped
characters and backslash-newline continuation; comments and semicolon separators.
Exact byte spans and source line ranges survive Unicode and multiline strings.
Unknown commands, unterminated quotes, mismatched package declarations and
ambiguous repeated named sections fail explicitly. Reopening/merging named
sections and arbitrary shell syntax are not simulated.

Within a section, option assignment replaces the current scalar/list value;
subsequent list commands append, preserving all occurrence source spans. Anonymous
section indices count sections of that type, including named sections. Parsed
configuration is an observation, not proof it was applied or effective.

Limits: 1 MiB UTF-8 input, no NUL, 10,000 commands, 4096-byte tokens, 32 arguments,
4096 sections, 128 settings/section, 256 occurrences/list values per setting,
128-byte ASCII identifiers. The containing worker must provide timeout,
cancellation around bounded parse calls and input/output resource controls.

**Returned configuration values can be secrets.** The technique wrapper must
classify and redact password/key/unsupported fields before artifact serialization;
raw `Section` and `Setting` deliberately implement neither `Debug` nor `Serialize`.
Four compile-fail doctests guard those exclusions; `Span` remains serializable.
Never manually print raw parsed values. This is not a credential-recovery feature.

```bash
cargo test --locked --offline
```

Synthetic tests cover comments, quotes, literal unevaluated shell expressions,
list/override behavior, malformed input, bounds and Unicode byte spans. An actual
OpenWrt artifact module lives at `techniques/openwrt-config`; see its README for
schema and read-only corpus validation. API ingestion remains a separate step.
