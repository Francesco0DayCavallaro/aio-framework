#include <aio/aio.h>
#include <aio/heap.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

extern void *aio_heap_glibc_backend_init(aio_heap_ctx_t *ctx);
extern void aio_heap_glibc_backend_fini(void *data);
extern void *aio_heap_jemalloc_backend_init(aio_heap_ctx_t *ctx);
extern void aio_heap_jemalloc_backend_fini(void *data);
extern void *aio_heap_slab_backend_init(aio_heap_ctx_t *ctx);
extern void aio_heap_slab_backend_fini(void *data);

/* Forward declarations for backend implementations */
struct aio_heap_ctx {
    aio_heap_allocator_t allocator;
    aio_heap_backend_t backend;
    aio_mem_backend_t *mem;
    void *dwctx;  // DWARF context
    void *backend_data;  // Allocator-specific data
};

struct aio_heap_arena { void *data; size_t size; uint64_t addr; };
struct aio_heap_chunk { void *data; size_t size; uint64_t addr; int free; int mmap; int is_arena; uint64_t fd; uint64_t bk; };
struct aio_heap_bin { void *data; };
struct aio_heap_cache { void *data; char *name; size_t obj_size; };
struct aio_heap_slab { void *data; uint64_t addr; int partial, full, free; size_t inuse, objects; };
struct aio_heap_object { void *data; uint64_t addr; int free; uint64_t next; };
struct aio_heap_stats {
    size_t total_arenas, total_chunks, free_chunks;
    size_t total_bytes, free_bytes, largest_free;
    size_t mmap_regions, mmap_bytes;
    size_t fastbin_counts[10];
    size_t smallbin_counts[64];
    size_t largebin_counts[64];
};

struct aio_heap_output_opts {
    aio_heap_format_t format;
    FILE *out;
    int pretty;
    int include_metadata;
    int include_data;
    size_t data_limit;
};

const aio_heap_output_opts_t aio_heap_default_output_opts = {
    .format = AIO_HEAP_FMT_SUMMARY,
    .out = NULL,
    .pretty = 0,
    .include_metadata = 1,
    .include_data = 0,
    .data_limit = 0,
};

/* ============================================================================
 * Context Management
 * ==========================================================================*/
aio_heap_ctx_t *aio_heap_open_pid(int pid, aio_heap_allocator_t allocator) {
    aio_heap_ctx_t *ctx = calloc(1, sizeof(aio_heap_ctx_t));
    if (!ctx) { aio_set_error(AIO_ERR_NOMEM); return NULL; }
    ctx->allocator = allocator;
    ctx->backend = AIO_HEAP_BACKEND_PTRACE;
    ctx->mem = aio_mem_open(AIO_MEM_BACKEND_PTRACE, NULL, pid);
    if (!ctx->mem) { free(ctx); return NULL; }

    switch (allocator) {
        case AIO_HEAP_ALLOC_GLIBC:
            ctx->backend_data = aio_heap_glibc_backend_init(ctx);
            break;
        case AIO_HEAP_ALLOC_JEMALLOC:
            ctx->backend_data = aio_heap_jemalloc_backend_init(ctx);
            break;
        default:
            break;
    }
    return ctx;
}

aio_heap_ctx_t *aio_heap_open_core(const char *path, aio_heap_allocator_t allocator) {
    aio_heap_ctx_t *ctx = calloc(1, sizeof(aio_heap_ctx_t));
    if (!ctx) { aio_set_error(AIO_ERR_NOMEM); return NULL; }
    ctx->allocator = allocator;
    ctx->backend = AIO_HEAP_BACKEND_CORE;
    ctx->mem = aio_mem_open(AIO_MEM_BACKEND_CORE, path, 0);
    if (!ctx->mem) { free(ctx); return NULL; }

    switch (allocator) {
        case AIO_HEAP_ALLOC_GLIBC:
            ctx->backend_data = aio_heap_glibc_backend_init(ctx);
            break;
        case AIO_HEAP_ALLOC_JEMALLOC:
            ctx->backend_data = aio_heap_jemalloc_backend_init(ctx);
            break;
        default:
            break;
    }
    return ctx;
}

aio_heap_ctx_t *aio_heap_open_vmcore(const char *path, const char *vmlinux_path) {
    aio_heap_ctx_t *ctx = calloc(1, sizeof(aio_heap_ctx_t));
    if (!ctx) { aio_set_error(AIO_ERR_NOMEM); return NULL; }
    ctx->allocator = AIO_HEAP_ALLOC_SLAB;
    ctx->backend = AIO_HEAP_BACKEND_VMCORE;
    ctx->mem = aio_mem_open(AIO_MEM_BACKEND_VMCORE, path, 0);
    if (!ctx->mem) { free(ctx); return NULL; }

    ctx->backend_data = aio_heap_slab_backend_init(ctx);
    return ctx;
}

void aio_heap_close(aio_heap_ctx_t *ctx) {
    if (!ctx) return;

    if (ctx->backend_data) {
        switch (ctx->allocator) {
            case AIO_HEAP_ALLOC_GLIBC:
                aio_heap_glibc_backend_fini(ctx->backend_data);
                break;
            case AIO_HEAP_ALLOC_JEMALLOC:
                aio_heap_jemalloc_backend_fini(ctx->backend_data);
                break;
            case AIO_HEAP_ALLOC_SLAB:
                aio_heap_slab_backend_fini(ctx->backend_data);
                break;
        }
    }

    if (ctx->mem) aio_mem_close(ctx->mem);
    if (ctx->dwctx) { /* free DWARF context */ }
    free(ctx);
}

aio_error_t aio_heap_last_error(const aio_heap_ctx_t *ctx) {
    (void)ctx;
    return aio_last_error();
}

const char *aio_heap_strerror(aio_error_t err) {
    return aio_strerror(err);
}

/* ============================================================================
 * Backend dispatch - forward to allocator-specific implementations
 * ==========================================================================*/
extern aio_heap_arena_t *aio_heap_glibc_main_arena(aio_heap_ctx_t *ctx);
extern aio_heap_arena_t *aio_heap_glibc_thread_arena(aio_heap_ctx_t *ctx, size_t index);
extern size_t aio_heap_glibc_arena_count(aio_heap_ctx_t *ctx);
extern void aio_heap_glibc_iterate_arenas(aio_heap_ctx_t *ctx, aio_heap_arena_cb cb, void *user);
extern aio_heap_bin_t *aio_heap_glibc_get_bin(aio_heap_arena_t *arena, aio_heap_glibc_bin_type_t type, size_t idx);
extern void aio_heap_glibc_iterate_chunks(aio_heap_arena_t *arena, aio_heap_chunk_cb cb, void *user);
extern void aio_heap_glibc_iterate_bin(aio_heap_bin_t *bin, aio_heap_chunk_cb cb, void *user);
extern void aio_heap_glibc_iterate_fastbin(aio_heap_arena_t *arena, size_t idx, aio_heap_chunk_cb cb, void *user);
extern void aio_heap_glibc_iterate_tcache(aio_heap_arena_t *arena, aio_heap_chunk_cb cb, void *user);
extern aio_heap_chunk_t *aio_heap_glibc_top_chunk(aio_heap_arena_t *arena);
extern void aio_heap_glibc_iterate_mmap(aio_heap_arena_t *arena, aio_heap_chunk_cb cb, void *user);

extern size_t aio_heap_jemalloc_arena_count(aio_heap_ctx_t *ctx);
extern aio_heap_arena_t *aio_heap_jemalloc_arena(aio_heap_ctx_t *ctx, size_t index);
extern uint64_t aio_heap_jemalloc_arena_addr(const aio_heap_arena_t *arena);
extern size_t aio_heap_jemalloc_arena_nbins(const aio_heap_arena_t *arena);
extern aio_heap_bin_t *aio_heap_jemalloc_bin(aio_heap_arena_t *arena, size_t bin_index);
extern void aio_heap_jemalloc_iterate_bins(aio_heap_arena_t *arena, aio_heap_chunk_cb cb, void *user);
extern void aio_heap_jemalloc_iterate_extents(aio_heap_arena_t *arena, aio_heap_chunk_cb cb, void *user);
extern void aio_heap_jemalloc_iterate_tcache(aio_heap_ctx_t *ctx, aio_heap_chunk_cb cb, void *user);

extern aio_heap_cache_t *aio_heap_slab_find_cache(aio_heap_ctx_t *ctx, const char *name);
extern void aio_heap_slab_iterate_caches(aio_heap_ctx_t *ctx, aio_heap_cache_cb cb, void *user);
extern const char *aio_heap_cache_name(const aio_heap_cache_t *cache);
extern size_t aio_heap_cache_object_size(const aio_heap_cache_t *cache);
extern size_t aio_heap_cache_slab_order(const aio_heap_cache_t *cache);
extern unsigned int aio_heap_cache_flags(const aio_heap_cache_t *cache);
extern uint64_t aio_heap_cache_addr(const aio_heap_cache_t *cache);
extern void aio_heap_cache_iterate_slabs(aio_heap_cache_t *cache, aio_heap_slab_cb cb, void *user);
extern uint64_t aio_heap_slab_addr(const aio_heap_slab_t *slab);
extern int aio_heap_slab_is_partial(const aio_heap_slab_t *slab);
extern int aio_heap_slab_is_full(const aio_heap_slab_t *slab);
extern int aio_heap_slab_is_free(const aio_heap_slab_t *slab);
extern size_t aio_heap_slab_inuse(const aio_heap_slab_t *slab);
extern size_t aio_heap_slab_objects(const aio_heap_slab_t *slab);
extern void aio_heap_slab_iterate_objects(aio_heap_slab_t *slab, aio_heap_object_cb cb, void *user);
extern uint64_t aio_heap_object_addr(const aio_heap_object_t *obj);
extern int aio_heap_object_is_free(const aio_heap_object_t *obj);
extern uint64_t aio_heap_object_freelist_next(const aio_heap_object_t *obj);
extern void aio_heap_slab_iterate_cpu_slabs(aio_heap_cache_t *cache, aio_heap_slab_cb cb, void *user);

/* Stats */
aio_heap_stats_t *aio_heap_stats_new(void) { return calloc(1, sizeof(aio_heap_stats_t)); }
void aio_heap_stats_free(aio_heap_stats_t *stats) { free(stats); }
int aio_heap_collect_stats(aio_heap_ctx_t *ctx, aio_heap_stats_t *stats) { (void)ctx; (void)stats; return 0; }
size_t aio_heap_stats_total_arenas(const aio_heap_stats_t *stats) { return stats ? stats->total_arenas : 0; }
size_t aio_heap_stats_total_chunks(const aio_heap_stats_t *stats) { return stats ? stats->total_chunks : 0; }
size_t aio_heap_stats_free_chunks(const aio_heap_stats_t *stats) { return stats ? stats->free_chunks : 0; }
size_t aio_heap_stats_total_bytes(const aio_heap_stats_t *stats) { return stats ? stats->total_bytes : 0; }
size_t aio_heap_stats_free_bytes(const aio_heap_stats_t *stats) { return stats ? stats->free_bytes : 0; }
size_t aio_heap_stats_largest_free(const aio_heap_stats_t *stats) { return stats ? stats->largest_free : 0; }
size_t aio_heap_stats_mmap_regions(const aio_heap_stats_t *stats) { return stats ? stats->mmap_regions : 0; }
size_t aio_heap_stats_mmap_bytes(const aio_heap_stats_t *stats) { return stats ? stats->mmap_bytes : 0; }
size_t aio_heap_stats_fastbin_count(const aio_heap_stats_t *stats, size_t idx) { return (stats && idx < 10) ? stats->fastbin_counts[idx] : 0; }
size_t aio_heap_stats_smallbin_count(const aio_heap_stats_t *stats, size_t idx) { return (stats && idx < 64) ? stats->smallbin_counts[idx] : 0; }
size_t aio_heap_stats_largebin_count(const aio_heap_stats_t *stats, size_t idx) { return (stats && idx < 64) ? stats->largebin_counts[idx] : 0; }

/* Output */
int aio_heap_dump_arena(aio_heap_arena_t *arena, const aio_heap_output_opts_t *opts) { (void)arena; (void)opts; return 0; }
int aio_heap_dump_cache(aio_heap_cache_t *cache, const aio_heap_output_opts_t *opts) { (void)cache; (void)opts; return 0; }
int aio_heap_dump_stats(aio_heap_stats_t *stats, const aio_heap_output_opts_t *opts) { (void)stats; (void)opts; return 0; }

/* Symbol resolution */
uint64_t aio_heap_resolve_symbol(aio_heap_ctx_t *ctx, const char *name) { (void)ctx; (void)name; return 0; }
ssize_t aio_heap_read_mem(aio_heap_ctx_t *ctx, uint64_t addr, void *buf, size_t len) {
    return ctx && ctx->mem ? aio_mem_read(ctx->mem, addr, buf, len) : -1;
}
void aio_heap_cache_free(aio_heap_cache_t *cache) { (void)cache; }

/* Version */
const char *aio_heap_version(void) { return AIO_VERSION_STRING; }
int aio_heap_api_version(void) { return aio_version(); }