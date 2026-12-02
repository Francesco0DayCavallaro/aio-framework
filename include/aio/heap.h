#ifndef AIO_HEAP_H
#define AIO_HEAP_H

/**
 * @file heap.h
 * @brief Heap Visualization & Analysis
 *
 * Supports: glibc (ptmalloc2), jemalloc, Linux kernel slab/slub
 * Backends: ptrace (live), ELF coredump, kernel vmcore
 * Output: JSON, GraphML, Summary, Raw
 */

#include <aio/aio.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Types & Enums
 * ==========================================================================*/
typedef enum {
    AIO_HEAP_ALLOC_GLIBC    = 1,  // ptmalloc2 (glibc)
    AIO_HEAP_ALLOC_JEMALLOC = 2,  // jemalloc
    AIO_HEAP_ALLOC_SLAB     = 3,  // Linux kernel slab/slub
} aio_heap_allocator_t;

typedef enum {
    AIO_HEAP_BACKEND_PTRACE = 1,  // Live process via ptrace
    AIO_HEAP_BACKEND_CORE   = 2,  // ELF coredump
    AIO_HEAP_BACKEND_VMCORE = 3,  // Kernel vmcore (kdump)
} aio_heap_backend_t;

typedef enum {
    AIO_HEAP_FMT_JSON    = 1,
    AIO_HEAP_FMT_GRAPHML = 2,
    AIO_HEAP_FMT_SUMMARY = 3,
    AIO_HEAP_FMT_RAW     = 4,
} aio_heap_format_t;

typedef enum {
    AIO_HEAP_GLIBC_BIN_FAST      = 0,
    AIO_HEAP_GLIBC_BIN_UNSORTED  = 1,
    AIO_HEAP_GLIBC_BIN_SMALL     = 2,
    AIO_HEAP_GLIBC_BIN_LARGE     = 3,
    AIO_HEAP_GLIBC_BIN_TCACHE    = 4,
} aio_heap_glibc_bin_type_t;

/* Forward declarations */
typedef struct aio_heap_ctx       aio_heap_ctx_t;
typedef struct aio_heap_arena     aio_heap_arena_t;
typedef struct aio_heap_chunk     aio_heap_chunk_t;
typedef struct aio_heap_bin       aio_heap_bin_t;
typedef struct aio_heap_cache     aio_heap_cache_t;
typedef struct aio_heap_slab      aio_heap_slab_t;
typedef struct aio_heap_object    aio_heap_object_t;
typedef struct aio_heap_stats     aio_heap_stats_t;
typedef struct aio_heap_output_opts aio_heap_output_opts_t;

/* ============================================================================
 * Context Management
 * ==========================================================================*/

/** Open live process */
aio_heap_ctx_t *aio_heap_open_pid(int pid, aio_heap_allocator_t allocator);

/** Open coredump */
aio_heap_ctx_t *aio_heap_open_core(const char *path, aio_heap_allocator_t allocator);

/** Open kernel vmcore */
aio_heap_ctx_t *aio_heap_open_vmcore(const char *path, const char *vmlinux_path);

/** Close context */
void aio_heap_close(aio_heap_ctx_t *ctx);

/** Get last error */
aio_error_t aio_heap_last_error(const aio_heap_ctx_t *ctx);
const char *aio_heap_strerror(aio_error_t err);

/* ============================================================================
 * glibc malloc API
 * ==========================================================================*/

/** Get main arena */
aio_heap_arena_t *aio_heap_glibc_main_arena(aio_heap_ctx_t *ctx);

/** Get thread arena by index */
aio_heap_arena_t *aio_heap_glibc_thread_arena(aio_heap_ctx_t *ctx, size_t index);

/** Count thread arenas */
size_t aio_heap_glibc_arena_count(aio_heap_ctx_t *ctx);

/** Arena iteration callback */
typedef int (*aio_heap_arena_cb)(aio_heap_arena_t *arena, void *user);
void aio_heap_glibc_iterate_arenas(aio_heap_ctx_t *ctx, aio_heap_arena_cb cb, void *user);

/** Get bin by type and index */
aio_heap_bin_t *aio_heap_glibc_get_bin(aio_heap_arena_t *arena,
                                        aio_heap_glibc_bin_type_t type, size_t idx);

/** Chunk iteration callback */
typedef int (*aio_heap_chunk_cb)(aio_heap_chunk_t *chunk, void *user);
void aio_heap_glibc_iterate_chunks(aio_heap_arena_t *arena, aio_heap_chunk_cb cb, void *user);
void aio_heap_glibc_iterate_bin(aio_heap_bin_t *bin, aio_heap_chunk_cb cb, void *user);
void aio_heap_glibc_iterate_fastbin(aio_heap_arena_t *arena, size_t idx,
                                     aio_heap_chunk_cb cb, void *user);
void aio_heap_glibc_iterate_tcache(aio_heap_arena_t *arena, aio_heap_chunk_cb cb, void *user);

/** Top chunk / mmap regions */
aio_heap_chunk_t *aio_heap_glibc_top_chunk(aio_heap_arena_t *arena);
void aio_heap_glibc_iterate_mmap(aio_heap_arena_t *arena, aio_heap_chunk_cb cb, void *user);

/** Chunk metadata */
uint64_t aio_heap_chunk_addr(const aio_heap_chunk_t *chunk);
size_t aio_heap_chunk_size(const aio_heap_chunk_t *chunk);
int aio_heap_chunk_is_free(const aio_heap_chunk_t *chunk);
int aio_heap_chunk_is_mmap(const aio_heap_chunk_t *chunk);
int aio_heap_chunk_is_arena(const aio_heap_chunk_t *chunk);
uint64_t aio_heap_chunk_fd(const aio_heap_chunk_t *chunk);
uint64_t aio_heap_chunk_bk(const aio_heap_chunk_t *chunk);

/* ============================================================================
 * jemalloc API
 * ==========================================================================*/

size_t aio_heap_jemalloc_arena_count(aio_heap_ctx_t *ctx);
aio_heap_arena_t *aio_heap_jemalloc_arena(aio_heap_ctx_t *ctx, size_t index);
uint64_t aio_heap_jemalloc_arena_addr(const aio_heap_arena_t *arena);
size_t aio_heap_jemalloc_arena_nbins(const aio_heap_arena_t *arena);
aio_heap_bin_t *aio_heap_jemalloc_bin(aio_heap_arena_t *arena, size_t bin_index);
void aio_heap_jemalloc_iterate_bins(aio_heap_arena_t *arena, aio_heap_chunk_cb cb, void *user);
void aio_heap_jemalloc_iterate_extents(aio_heap_arena_t *arena, aio_heap_chunk_cb cb, void *user);
void aio_heap_jemalloc_iterate_tcache(aio_heap_ctx_t *ctx, aio_heap_chunk_cb cb, void *user);

/* ============================================================================
 * Kernel Slab API
 * ==========================================================================*/

/** Find cache by name (e.g., "kmalloc-256", "dentry", "inode_cache") */
aio_heap_cache_t *aio_heap_slab_find_cache(aio_heap_ctx_t *ctx, const char *name);

/** Iterate all caches */
typedef int (*aio_heap_cache_cb)(aio_heap_cache_t *cache, void *user);
void aio_heap_slab_iterate_caches(aio_heap_ctx_t *ctx, aio_heap_cache_cb cb, void *user);

/** Cache metadata */
const char *aio_heap_cache_name(const aio_heap_cache_t *cache);
size_t aio_heap_cache_object_size(const aio_heap_cache_t *cache);
size_t aio_heap_cache_slab_order(const aio_heap_cache_t *cache);
unsigned int aio_heap_cache_flags(const aio_heap_cache_t *cache);
uint64_t aio_heap_cache_addr(const aio_heap_cache_t *cache);

/** Slab iteration within cache */
typedef int (*aio_heap_slab_cb)(aio_heap_slab_t *slab, void *user);
void aio_heap_cache_iterate_slabs(aio_heap_cache_t *cache, aio_heap_slab_cb cb, void *user);

/** Slab metadata */
uint64_t aio_heap_slab_addr(const aio_heap_slab_t *slab);
int aio_heap_slab_is_partial(const aio_heap_slab_t *slab);
int aio_heap_slab_is_full(const aio_heap_slab_t *slab);
int aio_heap_slab_is_free(const aio_heap_slab_t *slab);
size_t aio_heap_slab_inuse(const aio_heap_slab_t *slab);
size_t aio_heap_slab_objects(const aio_heap_slab_t *slab);

/** Object iteration within slab */
typedef int (*aio_heap_object_cb)(aio_heap_object_t *obj, void *user);
void aio_heap_slab_iterate_objects(aio_heap_slab_t *slab, aio_heap_object_cb cb, void *user);

/** Object metadata */
uint64_t aio_heap_object_addr(const aio_heap_object_t *obj);
int aio_heap_object_is_free(const aio_heap_object_t *obj);
uint64_t aio_heap_object_freelist_next(const aio_heap_object_t *obj);

/** Per-CPU caches (SLUB) */
void aio_heap_slab_iterate_cpu_slabs(aio_heap_cache_t *cache, aio_heap_slab_cb cb, void *user);

/* ============================================================================
 * Statistics
 * ==========================================================================*/

aio_heap_stats_t *aio_heap_stats_new(void);
void aio_heap_stats_free(aio_heap_stats_t *stats);

/** Collect stats from context */
int aio_heap_collect_stats(aio_heap_ctx_t *ctx, aio_heap_stats_t *stats);

/** Stats accessors */
size_t aio_heap_stats_total_arenas(const aio_heap_stats_t *stats);
size_t aio_heap_stats_total_chunks(const aio_heap_stats_t *stats);
size_t aio_heap_stats_free_chunks(const aio_heap_stats_t *stats);
size_t aio_heap_stats_total_bytes(const aio_heap_stats_t *stats);
size_t aio_heap_stats_free_bytes(const aio_heap_stats_t *stats);
size_t aio_heap_stats_largest_free(const aio_heap_stats_t *stats);
size_t aio_heap_stats_mmap_regions(const aio_heap_stats_t *stats);
size_t aio_heap_stats_mmap_bytes(const aio_heap_stats_t *stats);

/* Per-bin stats (glibc) */
size_t aio_heap_stats_fastbin_count(const aio_heap_stats_t *stats, size_t idx);
size_t aio_heap_stats_smallbin_count(const aio_heap_stats_t *stats, size_t idx);
size_t aio_heap_stats_largebin_count(const aio_heap_stats_t *stats, size_t idx);

/* ============================================================================
 * Output
 * ==========================================================================*/

struct aio_heap_output_opts {
    aio_heap_format_t format;
    FILE *out;              // NULL = stdout
    int pretty;             // Pretty print JSON/GraphML
    int include_metadata;   // Include addresses, sizes, flags
    int include_data;       // Include chunk/user data (hex dump)
    size_t data_limit;      // Max bytes per chunk (0 = unlimited)
};

extern const aio_heap_output_opts_t aio_heap_default_output_opts;

/** Dump arena/cache/stats to output */
int aio_heap_dump_arena(aio_heap_arena_t *arena, const aio_heap_output_opts_t *opts);
int aio_heap_dump_cache(aio_heap_cache_t *cache, const aio_heap_output_opts_t *opts);
int aio_heap_dump_stats(aio_heap_stats_t *stats, const aio_heap_output_opts_t *opts);

/* ============================================================================
 * Symbol Resolution
 * ==========================================================================*/

/** Resolve symbol in target process / vmcore */
uint64_t aio_heap_resolve_symbol(aio_heap_ctx_t *ctx, const char *name);

/** Read memory from target */
ssize_t aio_heap_read_mem(aio_heap_ctx_t *ctx, uint64_t addr, void *buf, size_t len);

/** Free cache (for slab allocator) */
void aio_heap_cache_free(aio_heap_cache_t *cache);

/* ============================================================================
 * Version
 * ==========================================================================*/

const char *aio_heap_version(void);
int aio_heap_api_version(void);  // Major * 10000 + Minor * 100 + Patch

#ifdef __cplusplus
}
#endif

#endif /* AIO_HEAP_H */