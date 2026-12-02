cmake_minimum_required(VERSION 3.20)
project(aio-framework
    VERSION 1.0.0
    LANGUAGES C
    DESCRIPTION "All-In-One Binary Analysis Framework: ELF stub, Ghidra triage, Heap viz, Shellcode kit"
)

# Policies
cmake_policy(SET CMP0077 NEW)  # option() honors normal variables
cmake_policy(SET CMP0091 NEW)  # find_package() <PackageName>_ROOT

# Default build type
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

# C standard
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# Warning flags
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options(
        -Wall -Wextra -Wpedantic
        -Wno-unused-parameter
        -Wno-missing-field-initializers
    )
endif()

# Optimization
if(CMAKE_BUILD_TYPE STREQUAL "Release")
    add_compile_options(-O3 -DNDEBUG)
elseif(CMAKE_BUILD_TYPE STREQUAL "Debug")
    add_compile_options(-O0 -g3 -fsanitize=address,undefined)
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fsanitize=address,undefined")
endif()

# Install prefixes
set(CMAKE_INSTALL_PREFIX "${CMAKE_INSTALL_PREFIX}/aio" CACHE PATH "Install prefix" FORCE)
set(AIO_INSTALL_INCLUDEDIR "include/aio")
set(AIO_INSTALL_LIBDIR "lib")
set(AIO_INSTALL_BINDIR "bin")

# Options
option(AIO_BUILD_SHARED "Build shared libraries" ON)
option(AIO_BUILD_STATIC "Build static libraries" ON)
option(AIO_BUILD_CLI "Build CLI tool" ON)
option(AIO_BUILD_TESTS "Build tests" ON)
option(AIO_ENABLE_PYTHON "Build Python bindings" OFF)
option(AIO_CROSS_COMPILE "Cross-compilation mode (freestanding ELF)" OFF)

# Find dependencies
find_package(Threads REQUIRED)

# JSON-C for GUI API
find_package(json-c CONFIG)
if(NOT json-c_FOUND)
    find_package(json-c REQUIRED)
endif()

# Python bindings (optional)
if(AIO_ENABLE_PYTHON)
    find_package(Python3 COMPONENTS Development REQUIRED)
    find_package(pybind11 CONFIG REQUIRED)
endif()

# ------------------------------------------------------------
# Core library (shared infrastructure)
# ------------------------------------------------------------
add_library(aio-core
    src/core/error.c
    src/core/arch.c
    src/core/elf.c
    src/core/mem.c
)
target_include_directories(aio-core PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src/core>
)
target_include_directories(aio-core PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/core)
target_link_libraries(aio-core PUBLIC Threads::Threads)
set_target_properties(aio-core PROPERTIES
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR}
    POSITION_INDEPENDENT_CODE ${AIO_BUILD_SHARED}
)

# ------------------------------------------------------------
# ELF Stub library
# ------------------------------------------------------------
add_library(aio-elf-stub
    src/elf-stub/generator.c
)
target_include_directories(aio-elf-stub PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)
target_link_libraries(aio-elf-stub PUBLIC aio-core)
set_target_properties(aio-elf-stub PROPERTIES
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR}
    POSITION_INDEPENDENT_CODE ${AIO_BUILD_SHARED}
)

# ------------------------------------------------------------
# Ghidra Triage library (C wrapper around Python/Jython)
# ------------------------------------------------------------
add_library(aio-ghidra-triage
    src/ghidra-triage/triage_wrapper.c
)
target_include_directories(aio-ghidra-triage PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)
target_link_libraries(aio-ghidra-triage PUBLIC aio-core)
set_target_properties(aio-ghidra-triage PROPERTIES
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR}
    POSITION_INDEPENDENT_CODE ${AIO_BUILD_SHARED}
)

# ------------------------------------------------------------
# Heap Visualization library
# ------------------------------------------------------------
add_library(aio-heap-viz
    src/heap-viz/api.c
    src/heap-viz/glibc.c
    src/heap-viz/jemalloc.c
    src/heap-viz/slab.c
    src/heap-viz/stats.c
    src/heap-viz/output.c
    src/heap-viz/dwarf.c
    src/heap-viz/backends/ptrace.c
    src/heap-viz/backends/core.c
    src/heap-viz/backends/vmcore.c
)
target_include_directories(aio-heap-viz PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src/heap-viz>
)
target_include_directories(aio-heap-viz PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/heap-viz)
target_link_libraries(aio-heap-viz PUBLIC aio-core Threads::Threads dl json-c)
set_target_properties(aio-heap-viz PROPERTIES
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR}
    POSITION_INDEPENDENT_CODE ${AIO_BUILD_SHARED}
)

# ------------------------------------------------------------
# Shellcode library
# ------------------------------------------------------------
add_library(aio-shellcode
    src/shellcode/encoder.c
    src/shellcode/templates.c
    src/shellcode/decoder.c
)
target_include_directories(aio-shellcode PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)
target_link_libraries(aio-shellcode PUBLIC aio-core)
set_target_properties(aio-shellcode PROPERTIES
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR}
    POSITION_INDEPENDENT_CODE ${AIO_BUILD_SHARED}
)

# ------------------------------------------------------------
# GUI library
# ------------------------------------------------------------
add_library(aio-gui
    src/gui/server.c
)
target_include_directories(aio-gui PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src/gui>
)
target_link_libraries(aio-gui PUBLIC aio-core Threads::Threads json-c)
set_target_properties(aio-gui PROPERTIES
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR}
    POSITION_INDEPENDENT_CODE ${AIO_BUILD_SHARED}
)

# ------------------------------------------------------------
# CLI tool
# ------------------------------------------------------------
if(AIO_BUILD_CLI)
    add_executable(aio
        cli/main.c
        cli/cmd_elf_stub.c
        cli/cmd_triage.c
        cli/cmd_heap.c
        cli/cmd_shellcode.c
        cli/cmd_gui.c
    )
    target_include_directories(aio PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${CMAKE_CURRENT_SOURCE_DIR}/cli
    )
    target_link_libraries(aio PRIVATE
        aio-core aio-elf-stub aio-ghidra-triage aio-heap-viz aio-shellcode aio-gui
    )
    set_target_properties(aio PROPERTIES
        VERSION ${PROJECT_VERSION}
        SOVERSION ${PROJECT_VERSION_MAJOR}
    )
    install(TARGETS aio RUNTIME DESTINATION ${AIO_INSTALL_BINDIR})
endif()

# ------------------------------------------------------------
# Install targets
# ------------------------------------------------------------
install(TARGETS aio-core aio-elf-stub aio-ghidra-triage aio-heap-viz aio-shellcode aio-gui
    EXPORT aio-targets
    LIBRARY DESTINATION ${AIO_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${AIO_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${AIO_INSTALL_BINDIR}
    INCLUDES DESTINATION ${AIO_INSTALL_INCLUDEDIR}
)

install(DIRECTORY include/aio/
    DESTINATION ${AIO_INSTALL_INCLUDEDIR}
    FILES_MATCHING PATTERN "*.h"
)

install(EXPORT aio-targets
    FILE aio-targets.cmake
    NAMESPACE aio::
    DESTINATION lib/cmake/aio
)

include(CMakePackageConfigHelpers)
write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/aio-config-version.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)

configure_package_config_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/aio-config.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/aio-config.cmake
    INSTALL_DESTINATION lib/cmake/aio
)

install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/aio-config.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/aio-config-version.cmake
    DESTINATION lib/cmake/aio
)

# ------------------------------------------------------------
# Manpages
# ------------------------------------------------------------
install(FILES
    docs/aio.1
    docs/aio-elf-stub.1
    docs/aio-triage.1
    docs/aio-heap.1
    docs/aio-shellcode.1
    docs/aio-gui.1
    DESTINATION share/man/man1
)

# ------------------------------------------------------------
# Tests
# ------------------------------------------------------------
if(AIO_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

# ------------------------------------------------------------
# Python bindings
# ------------------------------------------------------------
if(AIO_ENABLE_PYTHON)
    add_subdirectory(bindings/python)
endif()

# ------------------------------------------------------------
# Cross-compilation toolchain (for freestanding ELF)
# ------------------------------------------------------------
if(AIO_CROSS_COMPILE)
    include(cmake/cross-compile.cmake)
endif()