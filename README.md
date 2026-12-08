# StosanPack

A plain **x64 executable compression packer** (UPX-style): it compresses a PE's
sections and wraps them in a small loader stub that decompresses and runs the
original program. No anti-debugging or anti-reverse-engineering: just compression.

## About

StosanPack is a hobby project. I wrote the original packer by hand, in C++ and FASM, a long time ago;
it has now been revived and modernised with the help of [Claude Code](https://claude.com/claude-code).

## Parts

| Path | What |
| --- | --- |
| `engine/` | **PackEngine** — native C++ builder: parses the PE, compresses sections (LZMA, with a call/jmp filter for code) and optionally resources, wipes imports, appends the loader stub as a new `.ldata` section, writes the packed file. |
| `engine/stub/LoaderStub.asm` | FASM loader stub (MS64 COFF). Runs at start-up: decompresses sections/resources, restores relocations, rebuilds imports and TLS, jumps to the original entry point. Linked into the engine; `goStubGet`/`goStubSet` are its C interface. |
| `engine/lzma/` | LZMA encoder from the LZMA SDK (public domain). The decoder is hand-written FASM in the stub. |
| `tests/lzmatest.cpp` | Round-trips real PE data through the stub's decoder and compares byte for byte. |

## Build

Needs the MSVC toolchain and **FASM** on `PATH` (or set `FASM_EXE` / `FASM_INCLUDE`).

```powershell
cmake -S . -B build
cmake --build build --config Release
```

Usage:

```
packengine <input.exe> [output.exe] [-SkipResources]
    output.exe       defaults to <input>_packed.exe; you can also drop a file on packengine.exe
    -SkipResources   do not compress resources (by default they are; icons, manifest, version
                     info and message tables always stay readable). Use it for a DLL that other
                     programs load as data, such as a language DLL.
    --help           show the help (also -h, -?, /?)
```

Exit codes: 0 = packed, 1 = packing failed, 2 = bad command line.

## Status

Builds on VS 2026 / FASM 1.73 with CMake. Relocations (ASLR, relocated DLLs) and TLS work; compression is
LZMA with a call/jmp filter. Tested on a set of real-world x64 tools and DLLs.

## License

MIT, see [LICENSE](LICENSE). The LZMA encoder in `engine/lzma/` is from the LZMA SDK (public domain); the
decoder in the loader stub is our own, so packed programs carry no third-party licence.
