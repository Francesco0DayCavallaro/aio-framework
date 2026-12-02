# AIO Framework

**All-In-One Binary Analysis Framework**

Unifies: ELF Stub Generator, Ghidra Headless Triage, Heap Visualization, Shellcode Kit, and Web GUI.

## Features

| Module | Description |
|--------|-------------|
| **ELF Stub** | Generate minimal freestanding ELF binaries (x86_64, AArch64) |
| **Ghidra Triage** | Automated binary analysis via Ghidra headless: imports, call sites, suspicious strings |
| **Heap Viz** | Analyze glibc ptmalloc2, jemalloc, Linux slab/slub from live processes, coredumps, vmcores |
| **Shellcode Kit** | Encode/decode (XOR, ADD, ROL, ROR, POLY), templates (execve, bind, reverse), decoder stubs |
| **Web GUI** | Browser-based interface at `http://localhost:8080` |

## Quick Start

```bash
# Build
cmake -B build -DAIO_BUILD_TESTS=ON
cmake --build build

# Run tests
ctest --test-dir build

# Install
cmake --install build --prefix /usr/local

# CLI usage
aio --help
aio elf-stub --arch x86_64 --output stub.elf
aio triage --binary /path/to/binary --output .
aio heap --pid 1234 --allocator glibc --format json
aio shellcode --generate --template execve --arch x86_64 -o sc.bin
aio gui --port 8080
```

## Python Bindings

```bash
cmake -B build -DAIO_ENABLE_PYTHON=ON
cmake --build build
```

```python
import aio

# Core
print(aio.version_string())
mem = aio.mem_open(aio.MemBackend.FILE, "/bin/ls")
data = aio.mem_read(mem, 0, 64)

# ELF Stub
aio.generate_simple(aio.ElfStubArch.X86_64, "stub.elf")

# Shellcode
sc = aio.template_generate(aio.TemplateConfig(
    arch=aio.ScArch.X86_64, type=aio.Template.EXECVE
))
encoded = aio.encode(aio.EncoderContext(data=sc, key=0x42, type=aio.Encoder.XOR))
stub = aio.decoder_stub(aio.ScArch.X86_64, aio.Encoder.XOR, 0x42)

# Heap
ctx = aio.open_pid(1234, aio.Allocator.GLIBC)
stats = aio.stats_new()
aio.collect_stats(ctx, stats)
print(f"Arenas: {aio.stats_total_arenas(stats)}")
aio.close(ctx)

# Triage
result = aio.run(aio.TriageConfig(
    binary_path="/path/to/binary",
    output_dir=".",
    ghidra_install="/opt/ghidra"
))

# GUI
server = aio.gui_start(aio.GuiConfig(port=8080))
# ... server.running ...
aio.gui_stop(server)
```

## Architecture Support

| Arch | ELF Stub | Shellcode | Heap (glibc) |
|------|----------|-----------|--------------|
| x86_64 | ✅ | ✅ | ✅ |
| AArch64 | ✅ | ✅ | ✅ |
| ARM | ❌ | ✅ | ❌ |
| RISC-V64 | ❌ | ✅ | ❌ |

## Memory Backends

| Backend | Source | Use Case |
|---------|--------|----------|
| `PTRACE` | Live PID | Running process analysis |
| `FILE` | Raw file | Firmware, memory dumps |
| `CORE` | ELF coredump | Post-crash analysis |
| `VMCORE` | Kernel vmcore | Kernel heap analysis |

## CLI Reference

```
aio <command> [options]

Commands:
  elf-stub    Generate freestanding ELF stub
  triage      Run Ghidra headless triage
  heap        Analyze heap (glibc/jemalloc/slab)
  shellcode   Encode/decode/generate shellcode
  gui         Start web-based GUI

Global options:
  -h, --help     Show help
  -v, --version  Show version
```

### elf-stub
```
aio elf-stub [options]
  -a, --arch ARCH       Architecture: x86_64, aarch64 (default: x86_64)
  -o, --output FILE     Output ELF path (default: freestanding.elf)
  -s, --strip           Strip symbols (default: on)
  -i, --inspect         Show disassembly
```

### triage
```
aio triage [options]
  -b, --binary FILE     Binary to analyze (required)
  -o, --output DIR      Output directory (default: .)
  -g, --ghidra PATH     Ghidra install dir (default: $GHIDRA_INSTALL_DIR)
  -t, --timeout SEC     Timeout (default: 300)
  --json FILE           Write JSON report
  --md FILE             Write Markdown report
```

### heap
```
aio heap [options]
  -p, --pid PID         Target process ID
  -c, --core FILE       ELF coredump file
  -v, --vmcore FILE     Kernel vmcore file
      --vmlinux FILE    vmlinux for symbols (vmcore)
  -a, --allocator TYPE  glibc, jemalloc, slab (default: glibc)
  -f, --format FMT      json, graphml, summary, raw (default: summary)
  -o, --output FILE     Output file (default: stdout)
      --pretty          Pretty print JSON
      --include-data    Include chunk data
```

### shellcode
```
aio shellcode [options]

Generate:
  --generate --template TYPE --arch ARCH [--port N] [--ip IP] [--cmd CMD] -o FILE
    TYPE: execve, bind, reverse

Encode:
  --encode --encoder TYPE --key KEY --bad-bytes BYTES -i INPUT -o OUTPUT
    TYPE: xor, add, rol, ror, poly

Decode:
  --decode --encoder TYPE --key KEY -i INPUT -o OUTPUT

Polymorphic (4 layers):
  --polymorphic --bad-bytes BYTES -i INPUT -o OUTPUT

Decoder stub:
  --decoder-stub --arch ARCH --encoder TYPE --key KEY -o OUTPUT

Find key:
  --find-key --encoder TYPE --bad-bytes BYTES -i INPUT
```

### gui
```
aio gui [options]
  -p, --port PORT       Port (default: 8080)
  -b, --bind ADDR       Bind address (default: 127.0.0.1)
  --no-browser          Don't auto-open browser
  -v, --verbose         Verbose logging
```

## Cross-Compilation

```bash
cmake -B build -DAIO_CROSS_COMPILE=ON -DAIO_TARGET_ARCH=aarch64 \
  -DCMAKE_TOOLCHAIN_FILE=cmake/cross-compile.cmake
```

## Requirements

- Linux (WSL2 works)
- GCC/Clang, CMake 3.20+
- json-c (for GUI)
- Ghidra (for triage)
- Python 3.8+, pybind11 (for Python bindings)

## License

MIT