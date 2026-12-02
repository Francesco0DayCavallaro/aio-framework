# Python Bindings

Python 3.8+ bindings for AIO Framework via pybind11.

## Build

```bash
cmake -B build -DAIO_ENABLE_PYTHON=ON
cmake --build build
```

## Install

```bash
cmake --install build --prefix /usr/local
# Or install to user site
pip install --user build/bindings/python
```

## Import

```python
import aio
print(aio.version_string())  # "1.0.0"
```

## Modules

### Core (`aio.aio_core`)
```python
from aio.aio_core import version, version_string, Error, strerror, last_error
from aio.aio_core import Arch, arch_from_string, arch_to_string, arch_ptr_size
from aio.aio_core import MemBackend, mem_open, mem_read, mem_type
from aio.aio_core import ELF64Ehdr, ELF64Phdr, elf64_parse, elf64_find_section

mem = aio.mem_open(aio.MemBackend.FILE, "/bin/ls")
data = aio.mem_read(mem, 0, 64)
```

### ELF Stub (`aio.aio_elf_stub`)
```python
from aio.aio_elf_stub import Arch as ElfStubArch, Config as ElfStubConfig, generate, generate_simple

aio.generate_simple(aio.ElfStubArch.X86_64, "stub.elf")
```

### Shellcode (`aio.aio_shellcode`)
```python
from aio.aio_shellcode import (
    Arch as ScArch, Template, Encoder,
    TemplateConfig, EncoderContext,
    template_generate, encode, decode, polymorphic, find_key,
    decoder_stub, bad_bytes_default
)

sc = aio.template_generate(aio.TemplateConfig(
    arch=aio.ScArch.X86_64, type=aio.Template.EXECVE
))
encoded = aio.encode(aio.EncoderContext(data=sc, key=0x42, type=aio.Encoder.XOR))
stub = aio.decoder_stub(aio.ScArch.X86_64, aio.Encoder.XOR, 0x42)
```

### Heap (`aio.aio_heap_viz`)
```python
from aio.aio_heap_viz import (
    Allocator, Backend, Format, GlibcBinType,
    Context, Arena, Chunk, Bin, Cache, Stats, OutputOpts,
    open_pid, open_core, open_vmcore, close,
    glibc_main_arena, glibc_thread_arena, glibc_arena_count, glibc_get_bin,
    chunk_addr, chunk_size, chunk_is_free, chunk_is_mmap, chunk_is_arena,
    chunk_fd, chunk_bk,
    jemalloc_arena_count, jemalloc_arena, jemalloc_arena_addr,
    jemalloc_arena_nbins, jemalloc_bin,
    slab_find_cache, cache_name, cache_object_size, cache_addr,
    stats_new, collect_stats,
    stats_total_arenas, stats_total_chunks, stats_free_chunks,
    stats_total_bytes, stats_free_bytes, stats_largest_free,
    stats_mmap_regions, stats_mmap_bytes,
    dump_stats,
)

ctx = aio.open_pid(1234, aio.Allocator.GLIBC)
stats = aio.stats_new()
aio.collect_stats(ctx, stats)
print(f"Arenas: {aio.stats_total_arenas(stats)}")
aio.close(ctx)
```

### Triage (`aio.aio_triage`)
```python
from aio.aio_triage import Config as TriageConfig, run, run_to_files

result = aio.run(aio.TriageConfig(
    binary_path="/path/to/binary",
    output_dir=".",
    ghidra_install="/opt/ghidra"
))
```

### GUI (`aio.aio_gui`)
```python
from aio.aio_gui import Config as GuiConfig, Server, run as gui_run, start as gui_start, stop as gui_stop

server = aio.gui_start(aio.GuiConfig(port=8080))
# server.running ...
aio.gui_stop(server)
```

## Requirements

- Python 3.8+
- pybind11 (via `find_package(pybind11 CONFIG REQUIRED)`)
- AIO Framework C libraries

## Link

```cmake
# Python modules are built as separate targets
# aio_core, aio_elf_stub, aio_heap_viz, aio_shellcode, aio_triage, aio_gui
```