# Tests

Unit tests for AIO Framework modules.

## Build

```bash
cmake -B build -DAIO_BUILD_TESTS=ON
cmake --build build
```

## Run

```bash
# All tests
ctest --test-dir build

# Specific test
ctest --test-dir build -R test_core
ctest --test-dir build -R test_shellcode

# Verbose
ctest --test-dir build --output-on-failure
```

## Tests

| Test | Module | Description |
|------|--------|-------------|
| `test_core` | core | Version, arch, error handling, memory backend |
| `test_elf_stub` | elf-stub | Generate x86_64 and AArch64 stubs |
| `test_shellcode` | shellcode | Templates, encode/decode, key finder, decoder stub |
| `test_heap` | heap-viz | Context open/close, stats allocation |
| `test_triage` | triage | Ghidra availability, run (skips if unavailable) |
| `test_gui` | gui | Server start/stop/is_running |

## Notes

- `test_core` requires `/etc/passwd` (skipped if missing)
- `test_heap` requires ptrace access (skipped in containers)
- `test_triage` requires Ghidra (skipped if unavailable)
- `test_gui` requires port 18080 free (skips if in use)