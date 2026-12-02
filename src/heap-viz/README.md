# Heap Visualization

Analyze heap allocators from live processes, coredumps, and kernel vmcores.

## Supported Allocators

| Allocator | Backend | Features |
|-----------|---------|----------|
| glibc ptmalloc2 | ptrace, core | Arenas, bins, chunks, fastbins, tcache, mmap |
| jemalloc | ptrace, core | Arenas, bins, extents, tcache |
| Linux slab/slub | vmcore | Caches, slabs, objects, per-CPU |

## Backends

| Backend | Source | Use Case |
|---------|--------|----------|
| `PTRACE` | Live PID | Running process analysis |
| `CORE` | ELF coredump | Post-crash analysis |
| `VMCORE` | Kernel vmcore | Kernel heap analysis |

## CLI

```bash
# Live process
aio heap --pid 1234 --allocator glibc --format json --pretty

# Core dump
aio heap --core core.dump --allocator glibc --format json -o report.json

# Kernel slab
aio heap --vmcore /var/crash/vmcore --vmlinux /boot/vmlinux --allocator slab
```

## API

```c
#include <aio/heap.h>

// Open context
aio_heap_ctx_t *ctx = aio_heap_open_pid(pid, AIO_HEAP_ALLOC_GLIBC);
aio_heap_ctx_t *ctx = aio_heap_open_core("core.dump", AIO_HEAP_ALLOC_GLIBC);
aio_heap_ctx_t *ctx = aio_heap_open_vmcore("vmcore", "/boot/vmlinux");

// glibc
aio_heap_arena_t *arena = aio_heap_glibc_main_arena(ctx);
aio_heap_glibc_iterate_chunks(arena, chunk_cb, user);

// jemalloc
size_t n = aio_heap_jemalloc_arena_count(ctx);
aio_heap_jemalloc_iterate_bins(arena, chunk_cb, user);

// slab
aio_heap_cache_t *cache = aio_heap_slab_find_cache(ctx, "kmalloc-256");
aio_heap_slab_iterate_caches(ctx, cache_cb, user);

// Statistics
aio_heap_stats_t *stats = aio_heap_stats_new();
aio_heap_collect_stats(ctx, stats);
size_t arenas = aio_heap_stats_total_arenas(stats);
size_t chunks = aio_heap_stats_total_chunks(stats);
aio_heap_dump_stats(stats, &aio_heap_default_output_opts);

aio_heap_close(ctx);
```

## Output Formats

- **JSON**: Structured data for programmatic use
- **GraphML**: Graph visualization (arenas → chunks)
- **Summary**: Human-readable text
- **Raw**: Binary chunk data

## Link

```cmake
target_link_libraries(your_target PRIVATE aio-heap-viz)
```