# AIO Framework

**All-In-One Binary Analysis Framework**

####**DISCLAIMER: For authorized security research and educational purposes only**

Unifies four powerful tools into a single cohesive library and CLI:

| Component | Description |
|-----------|-------------|
| **ELF Stub** | Generate minimal freestanding ELF binaries (x86_64, AArch64) |
| **Ghidra Triage** | Automated binary triage via Ghidra headless analysis |
| **Heap Viz** | Heap analysis for glibc, jemalloc, Linux slab (live/core/vmcore) |
| **Shellcode Kit** | Encoder/decoder (XOR, ADD, ROL, ROR, POLY), templates, decoder stubs |

---

## Quick Start

```bash
# Build
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j

# Install (optional)
cmake --install build --prefix /usr/local

# Use CLI
./build/aio --help
```

---

## CLI Usage

### ELF Stub Generator
```bash
# Generate x86_64 freestanding ELF
aio elf-stub --arch x86_64 --output stub.elf

# Generate AArch64 with disassembly
aio elf-stub --arch aarch64 --output stub_aarch64.elf --inspect
```

### Ghidra Triage
```bash
# Requires GHIDRA_INSTALL_DIR env var or --ghidra flag
export GHIDRA_INSTALL_DIR=/opt/ghidra
aio triage --binary target.bin --json report.json --md report.md
```

### Heap Analysis
```bash
# Live process (glibc)
aio heap --pid 1234 --allocator glibc --format json

# Coredump (jemalloc)
aio heap --core core.dump --allocator jemalloc --format summary

# Kernel vmcore (slab)
aio heap --vmcore vmcore --vmlinux vmlinux --allocator slab --cache kmalloc-256
```

### Shellcode Kit
```bash
# Generate execve shellcode
aio shellcode --generate --template execve --arch x86_64 -o shellcode.bin

# Encode with XOR, auto-find key avoiding bad bytes
aio shellcode --encode --encoder xor --bad-bytes 00,0a,0d -i shellcode.bin -o encoded.bin

# Polymorphic encode (4 layers)
aio shellcode --polymorphic --bad-bytes 00,0a -i shellcode.bin -o poly.bin

# Generate decoder stub
aio shellcode --decoder-stub --encoder xor --key 0x42 --arch x86_64 -o decoder.bin
```

---

## Library API

```c
#include <aio/aio.h>
#include <aio/elf.h>
#include <aio/triage.h>
#include <aio/heap.h>
#include <aio/shellcode.h>

// ELF Stub
aio_elf_stub_config_t cfg = AIO_ELF_STUB_CONFIG_DEFAULT;
cfg.arch = AIO_ELF_STUB_X86_64;
cfg.output_path = "stub.elf";
aio_elf_stub_generate(&cfg);

// Ghidra Triage
aio_triage_config_t tc = AIO_TRIAGE_CONFIG_DEFAULT;
tc.binary_path = "target.bin";
aio_triage_result_t *result;
aio_triage_run(&tc, &result);
// ... use result ...
aio_triage_result_free(result);

// Heap Analysis
aio_heap_ctx_t *ctx = aio_heap_open_pid(pid, AIO_HEAP_ALLOC_GLIBC);
aio_heap_stats_t *stats = aio_heap_stats_new();
aio_heap_collect_stats(ctx, stats);
aio_heap_dump_stats(stats, &(aio_heap_output_opts_t){.format = AIO_HEAP_FMT_JSON});
aio_heap_stats_free(stats);
aio_heap_close(ctx);

// Shellcode
uint8_t shellcode[] = { ... };
aio_sc_encoder_ctx_t ec = {
    .data = shellcode, .len = sizeof(shellcode),
    .key = 0, .type = AIO_SC_ENC_XOR,
    .bad_bytes = aio_sc_bad_bytes_default, .bad_bytes_len = 3
};
aio_sc_encode(&ec);  // auto-finds key
```

---

## Architecture

```
aio-framework/
├── include/aio/           # Public headers
│   ├── aio.h              # Core types, errors, arch, memory, ELF
│   ├── elf.h              # ELF stub generator
│   ├── triage.h           # Ghidra triage wrapper
│   ├── heap.h             # Heap visualization API
│   └── shellcode.h        # Shellcode encoder/decoder/templates
├── src/
│   ├── core/              # Shared infrastructure
│   ├── elf-stub/          # Freestanding ELF generator
│   ├── ghidra-triage/     # Ghidra headless wrapper
│   ├── heap-viz/          # Heap analysis (glibc/jemalloc/slab)
│   └── shellcode/         # Encoder, templates, decoder stubs
├── cli/                   # CLI entry point & subcommands
├── cmake/                 # CMake config
└── tests/                 # Unit & integration tests
```

---

## Building from Source

### Dependencies
- CMake ≥ 3.20
- C11 compiler (Clang/GCC)
- For heap: Linux headers, libdw (DWARF)
- For Ghidra triage: Ghidra installed (`GHIDRA_INSTALL_DIR`)
- For cross-compilation: `x86_64-linux-gnu-gcc`, `aarch64-linux-gnu-gcc`

### Options
```bash
cmake -B build \
  -DCMAKE_BUILD_TYPE=Release \
  -DAIO_BUILD_SHARED=ON \
  -DAIO_BUILD_STATIC=ON \
  -DAIO_BUILD_CLI=ON \
  -DAIO_BUILD_TESTS=ON \
  -DAIO_ENABLE_PYTHON=OFF \
  -DAIO_CROSS_COMPILE=OFF
```

### Cross-compilation (for ELF stubs)
```bash
cmake -B build -DAIO_CROSS_COMPILE=ON \
  -DCMAKE_TOOLCHAIN_FILE=cmake/cross-linux.cmake
```

---

## License

MIT License - see LICENSE file.
