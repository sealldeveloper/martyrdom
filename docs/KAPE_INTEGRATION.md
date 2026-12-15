# KapeFiles integration plan (native Martyrdom)

This branch is **not** 897 new forensic parsers. KapeFiles at commit
[`454c95aa23cff83f8a568589a6207b53e3b55f8b`](https://github.com/EricZimmerman/KapeFiles/tree/454c95aa23cff83f8a568589a6207b53e3b55f8b)
contains 432 `.tkape` acquisition targets and 465 `.mkape` module recipes.
A target chooses files to *collect*; a module supplies command lines for an
**external executable**, which is not included in that repository. Martyrdom
techniques require implemented, tested parsers and typed outputs. Treating a
KAPE filename selector or an external command as a working Martyrdom technique
would be misleading and, for some modules, unsafe. See
[KAPE app parser roadmap](KAPE_APP_ROADMAP.md) for reviewed chat, password
manager and drive-sync artifacts and their deliberately partial coverage.

## Phases

1. **Offline reference inventory:** pin the upstream revision; enumerate all
   definitions, enabled/disabled state, references, compound cycles and
   unsupported semantics. Do not execute any module, fetch a `BinaryUrl`, or
   follow a symlink outside the supplied local reference checkout. A source
   revision is provenance, not permission to run the listed commands.
2. **Read-only target matching:** separately design bounded acquisition-path
   matching for *reviewed* `.tkape` rules against indexed original evidence.
   `%user%`, wildcard, recursion, file masks, size filters, deleted files,
   compound inclusion and source-volume substitution do not map one-to-one to
   Martyrdom's current file-technique selectors. Preserve source and match
   provenance; distinguish "not acquired", "not selected", "unsupported rule"
   and "not found". Never turn a target match into a parsed finding by itself.
3. **Native artifact parsers:** implement and validate one family at a time
   against authorized real or controlled fixtures; retain the existing default-
   off behavior and source-specific data classification. A KAPE target can map
   partially to existing Martyrdom capabilities without completing the target.
   For example, `Targets/Apps/Signal.tkape` collects logs, `config.json`, an
   encrypted database and attachments, while the baseline Signal technique
   handles only some logs and already-readable databases. The target's historical
   comment about `config.json` containing a raw SQLCipher key does not cover
   modern OS-protected `encryptedKey` profiles; never promote comments to
   validated decryption recipes.
4. **External modules:** keep `.mkape` definitions as non-executable reference
   metadata. Each proposed tool integration needs an independent license,
   download and integrity policy, argument/environment review, supported-OS
   assessment, network and privilege boundary, bounded output parser, failure
   handling and tests. Do not run the original KAPE `CommandLine` inside a
   Martyrdom worker or automatically fetch `BinaryUrl`.

At the pinned revision, `Modules/Compound/bstrings_CryptoWallets.mkape` refers
to itself. Some compound module references reach definitions under
`Modules/!Disabled/`. A catalog must report these states without recursively
executing or silently enabling them. Disabled entries remain disabled by
policy even when referenced by an enabled definition.

KapeFiles is [MIT-licensed](https://github.com/EricZimmerman/KapeFiles/blob/454c95aa23cff83f8a568589a6207b53e3b55f8b/LICENSE);
retain the notice if redistributing its definitions. KAPE itself and the
third-party tools referenced by modules have **separate** rights and are not
bundled here. This plan and a catalog do not claim client-version compatibility,
complete evidence coverage, successful decryption, or execution of any module.
