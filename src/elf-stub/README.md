# ELF Stub Generator

Generate minimal freestanding ELF binaries for x86_64 and AArch64.

## Features

- **Architectures**: x86_64, AArch64 (ARM, RISC-V64 via cross-compile)
- **Freestanding**: No libc, no stdlib, no startup files
- **Minimal size**: ~200-400 bytes stripped
- **Custom entry**: Embedded assembly entry point with syscall exit
- **Inspection**: Optional disassembly output

## CLI

```bash
aio elf-stub --arch x86_64 --output stub.elf
aio elf-stub --arch aarch64 --output stub.elf --inspect
```

## API

```c
#include <aio/elf.h>

aio_elf_stub_config_t cfg = {
    .arch = AIO_ELF_STUB_X86_64,
    .output_path = "stub.elf",
    .strip = 1,
    .inspect = 0
};
aio_error_t err = aio_elf_stub_generate(&cfg);
```

## Cross-compilation

```bash
cmake -B build -DAIO_CROSS_COMPILE=ON -DAIO_TARGET_ARCH=aarch64 \
  -DCMAKE_TOOLCHAIN_FILE=cmake/cross-compile.cmake
cmake --build build
```

## Link

```cmake
target_link_libraries(your_target PRIVATE aio-elf-stub)
```