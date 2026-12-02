# Changelog

All notable changes to AIO Framework.

## [1.0.0] - 2026-12-02

### Added
- **Core**: Thread-local error handling, architecture abstraction, memory backends (ptrace, file, core, vmcore), ELF64 parsing
- **ELF Stub**: Freestanding ELF generation for x86_64 and AArch64 with embedded assembly
- **Ghidra Triage**: C wrapper for Ghidra headless analysis with embedded Jython script
- **Heap Viz**: glibc ptmalloc2, jemalloc, Linux slab/slub analysis with ptrace/core/vmcore backends
- **Shellcode**: XOR/ADD/ROL/ROR/POLY encoders, execve/bind/reverse templates, decoder stubs, polymorphic encoding
- **GUI**: Embedded HTTP server with 6-tab frontend (ELF Stub, Triage, Heap, Shellcode, API, About)
- **Python Bindings**: pybind11 modules for all 6 libraries
- **CLI**: Unified `aio` command with 5 subcommands
- **Tests**: Unit tests for all modules
- **Documentation**: Manpages (6), README.md per module, main README.md
- **Cross-compilation**: Toolchain for aarch64, arm, riscv64 freestanding ELF
- **Install**: CMake config, pkg-config, manpages, headers, libraries

### Architecture Support
| Arch | ELF Stub | Shellcode | Heap (glibc) |
|------|----------|-----------|--------------|
| x86_64 | ✅ | ✅ | ✅ |
| AArch64 | ✅ | ✅ | ✅ |
| ARM | ❌ | ✅ | ❌ |
| RISC-V64 | ❌ | ✅ | ❌ |

### Dependencies
- **Required**: CMake 3.20+, GCC/Clang, json-c
- **Optional**: Ghidra (triage), Python 3.8+ + pybind11 (bindings)

### License
MIT