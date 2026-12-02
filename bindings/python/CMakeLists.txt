# Python bindings for AIO Framework
# Requires: AIO_ENABLE_PYTHON=ON, pybind11, Python3

cmake_minimum_required(VERSION 3.20)
project(aio-python LANGUAGES CXX)

find_package(Python3 COMPONENTS Development REQUIRED)
find_package(pybind11 CONFIG REQUIRED)

# Core module
pybind11_add_module(aio_core
    core.cpp
)
target_link_libraries(aio_core PRIVATE aio-core)
target_include_directories(aio_core PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../..)

# ELF Stub module
pybind11_add_module(aio_elf_stub
    elf_stub.cpp
)
target_link_libraries(aio_elf_stub PRIVATE aio-elf-stub)
target_include_directories(aio_elf_stub PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../..)

# Heap Viz module
pybind11_add_module(aio_heap_viz
    heap_viz.cpp
)
target_link_libraries(aio_heap_viz PRIVATE aio-heap-viz)
target_include_directories(aio_heap_viz PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../..)

# Shellcode module
pybind11_add_module(aio_shellcode
    shellcode.cpp
)
target_link_libraries(aio_shellcode PRIVATE aio-shellcode)
target_include_directories(aio_shellcode PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../..)

# Triage module
pybind11_add_module(aio_triage
    triage.cpp
)
target_link_libraries(aio_triage PRIVATE aio-ghidra-triage)
target_include_directories(aio_triage PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../..)

# GUI module (optional, depends on json-c)
pybind11_add_module(aio_gui
    gui.cpp
)
target_link_libraries(aio_gui PRIVATE aio-gui)
target_include_directories(aio_gui PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../..)

# Install Python modules
install(TARGETS aio_core aio_elf_stub aio_heap_viz aio_shellcode aio_triage aio_gui
    LIBRARY DESTINATION ${AIO_INSTALL_LIBDIR}/python
)

# Package init
configure_file(__init__.py.in ${CMAKE_CURRENT_BINARY_DIR}/aio/__init__.py)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/aio/__init__.py
    DESTINATION ${AIO_INSTALL_LIBDIR}/python/aio
)