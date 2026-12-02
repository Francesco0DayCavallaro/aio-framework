# Core Library

Common infrastructure for all AIO Framework modules.

## Features

- **Version & Architecture**: Runtime version detection, arch abstraction (x86_64, AArch64, ARM, RISC-V64)
- **Thread-local Error Handling**: `aio_last_error()`, `aio_set_error()`, `aio_strerror()`
- **Memory Backends**: Unified read interface for ptrace, /proc/pid/mem, ELF coredump, kernel vmcore, raw files, memfd
- **ELF64 Parsing**: Minimal parser for program/section headers, symbol resolution, architecture detection

## API

```c
#include <aio/aio.h>

// Version
int aio_version(void);                    // 10000 = 1.0.0
const char *aio_version_string(void);     // "1.0.0"

// Architecture
aio_arch_t aio_arch_from_string(const char *str);
const char *aio_arch_to_string(aio_arch_t arch);
size_t aio_arch_ptr_size(aio_arch_t arch);

// Error handling
aio_error_t aio_last_error(void);
void aio_set_error(aio_error_t err);
const char *aio_strerror(aio_error_t err);

// Memory backends
aio_mem_backend_t *aio_mem_open(aio_mem_backend_type_t type, const char *path, int pid);
ssize_t aio_mem_read(aio_mem_backend_t *backend, uint64_t addr, void *buf, size_t len);
void aio_mem_close(aio_mem_backend_t *backend);

// ELF parsing
aio_elf_t *aio_elf_open(aio_mem_backend_t *mem);
aio_elf_t *aio_elf_open_file(const char *path);
uint64_t aio_elf_sym_addr(const aio_elf_t *elf, const char *name);
void aio_elf_iter_phdrs(const aio_elf_t *elf, aio_elf_phdr_cb cb, void *user);
```

## Build

```bash
cmake -B build -DAIO_BUILD_SHARED=ON
cmake --build build
```

## Link

```cmake
target_link_libraries(your_target PRIVATE aio-core)
```