# `org.martyrdom.memory-modules`

Native Rust `martyrdom.plugin/v1` data-source technique for `memory-dump` sources. Extracts loaded modules from Windows Minidump `ModuleListStream` and page-aligned in-memory PE (`MZ`/`PE`) headers including `ImageBase`, `SizeOfImage`, Export DLL names, and CodeView `RSDS` PDB paths.
