# CMake Modules

CMake configuration files for AIO Framework.

## Files

| File | Description |
|------|-------------|
| `aio-config.cmake.in` | Package config template for `find_package(aio)` |
| `cross-compile.cmake` | Cross-compilation toolchain for freestanding ELF |

## Usage

### find_package

```cmake
find_package(aio REQUIRED)
target_link_libraries(your_target PRIVATE aio::aio-core aio::aio-shellcode)
```

### Cross-compilation

```bash
cmake -B build -DAIO_CROSS_COMPILE=ON -DAIO_TARGET_ARCH=aarch64 \
  -DCMAKE_TOOLCHAIN_FILE=cmake/cross-compile.cmake
cmake --build build
```

Supported targets: `aarch64`, `arm`, `riscv64`

## Install

Installs to `${CMAKE_INSTALL_PREFIX}/lib/cmake/aio/`:
- `aio-config.cmake`
- `aio-config-version.cmake`
- `aio-targets.cmake`