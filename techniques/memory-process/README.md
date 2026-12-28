# `org.martyrdom.memory-process`

`org.martyrdom.memory-process` is a native Rust `martyrdom.plugin/v1` data-source technique for `memory-dump` sources. It analyzes Windows Minidump (`MDMP`) files, raw process memory dumps (including `KUSER_SHARED_DATA` / `memmap` dumps such as `dwm.exe.dmp`), and raw memory images offline without external tools or symbol servers.

It extracts:
- Minidump process & module streams (`memory.process`, `memory.module`)
- In-memory loaded PE modules (`MZ`/`PE`) with ImageBase, SizeOfImage, Export DLL name, and CodeView PDB paths (`memory.module`)
- Embedded PNG, JPEG, and BMP images with exact byte offsets, dimensions, and SHA-256 (`memory.carved_image`)
- Raw 32-bit BGRA/BGRX DWM/GDI framebuffer surfaces with autocorrelation-estimated width and height (`memory.framebuffer`)
- Network/remote-desktop endpoints (`memory.network`) and high-signal process/UNC/user/RDP indicators (`memory.process_indicator`)
