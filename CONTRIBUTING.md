# Contributing

## Development Setup

```bash
# Clone
git clone https://github.com/Francesco0DayCavallaro/aio-framework.git
cd aio-framework

# Build with tests and Python bindings
cmake -B build -DAIO_BUILD_TESTS=ON -DAIO_ENABLE_PYTHON=ON
cmake --build build

# Run tests
ctest --test-dir build

# Install locally
cmake --install build --prefix ~/.local
```

## Code Style

- C11 standard
- 4-space indentation
- `snake_case` for functions/variables
- `PascalCase` for types
- `UPPER_SNAKE_CASE` for macros/enums
- Prefix public APIs with module: `aio_elf_stub_`, `aio_heap_`, `aio_sc_`, `aio_triage_`, `aio_gui_`

## Testing

```bash
# Add test in tests/
# Update tests/CMakeLists.txt
# Run
ctest --test-dir build -R test_new --output-on-failure
```

## Pull Requests

1. Fork and create feature branch
2. Add tests for new functionality
3. Update relevant README.md
4. Update CHANGELOG.md
5. Ensure `ctest` passes
6. Submit PR

## Architecture

```
include/aio/          # Public headers
src/core/             # Core: error, arch, mem, elf
src/elf-stub/         # ELF stub generator
src/ghidra-triage/    # Ghidra headless wrapper
src/heap-viz/         # Heap analysis (glibc/jemalloc/slab)
src/shellcode/        # Shellcode kit
src/gui/              # HTTP server + embedded assets
cli/                  # Unified CLI
bindings/python/      # pybind11 modules
tests/                # Unit tests
docs/                 # Manpages
cmake/                # CMake config
```