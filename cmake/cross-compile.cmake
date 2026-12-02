# Cross-compilation toolchain for freestanding ELF targets
# Usage: cmake -DCMAKE_TOOLCHAIN_FILE=cmake/cross-compile.cmake -DAIO_CROSS_COMPILE=ON ..

if(NOT AIO_CROSS_COMPILE)
    return()
endif()

message(STATUS "Cross-compilation mode enabled for freestanding ELF targets")

# Generic cross-compilation setup
set(CMAKE_SYSTEM_NAME Generic)
set(CMAKE_SYSTEM_PROCESSOR ${AIO_TARGET_ARCH})

# Find cross-compiler
if(AIO_TARGET_ARCH STREQUAL "aarch64")
    set(CMAKE_C_COMPILER aarch64-linux-gnu-gcc)
    set(CMAKE_ASM_COMPILER aarch64-linux-gnu-gcc)
    set(CMAKE_AR aarch64-linux-gnu-ar)
    set(CMAKE_RANLIB aarch64-linux-gnu-ranlib)
    set(CMAKE_STRIP aarch64-linux-gnu-strip)
    set(AIO_ELF_STUB_AARCH64 1)
elseif(AIO_TARGET_ARCH STREQUAL "arm")
    set(CMAKE_C_COMPILER arm-linux-gnueabihf-gcc)
    set(CMAKE_ASM_COMPILER arm-linux-gnueabihf-gcc)
    set(CMAKE_AR arm-linux-gnueabihf-ar)
    set(CMAKE_RANLIB arm-linux-gnueabihf-ranlib)
    set(CMAKE_STRIP arm-linux-gnueabihf-strip)
    set(AIO_ELF_STUB_ARM 1)
elseif(AIO_TARGET_ARCH STREQUAL "riscv64")
    set(CMAKE_C_COMPILER riscv64-linux-gnu-gcc)
    set(CMAKE_ASM_COMPILER riscv64-linux-gnu-gcc)
    set(CMAKE_AR riscv64-linux-gnu-ar)
    set(CMAKE_RANLIB riscv64-linux-gnu-ranlib)
    set(CMAKE_STRIP riscv64-linux-gnu-strip)
    set(AIO_ELF_STUB_RISCV64 1)
else()
    message(FATAL_ERROR "Unsupported target arch: ${AIO_TARGET_ARCH}")
endif()

# Freestanding flags - no standard library
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -ffreestanding -nostdlib -nostartfiles -nodefaultlibs")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fno-builtin -fno-stack-protector")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -mgeneral-regs-only")

# Disable standard library find
set(CMAKE_FIND_LIBRARY_CUSTOM_LIB_SUFFIX "")
set(CMAKE_FIND_LIBRARY_PREFIXES "")
set(CMAKE_FIND_LIBRARY_SUFFIXES "")

# Install to target-specific prefix
set(CMAKE_INSTALL_PREFIX "${CMAKE_INSTALL_PREFIX}/${AIO_TARGET_ARCH}")

message(STATUS "Cross-compiler: ${CMAKE_C_COMPILER}")
message(STATUS "Target arch: ${AIO_TARGET_ARCH}")