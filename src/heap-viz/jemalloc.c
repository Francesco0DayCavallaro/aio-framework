#include <aio/aio.h>
#include <aio/heap.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint64_t addr;
    size_t nregs;
    size_t reg_size;
    uint64_t *regs;
    size_t reg_count;
} jemalloc_bin_t;

typedef struct {
    uint64_t addr;
    jemalloc_bin_t **bins;
    size_t bin_count;
} jemalloc_arena_t;

typedef struct {
    jemalloc_arena_t **arenas;
    size_t arena_count;
} jemalloc_data_t;

static int read_ptr(aio_heap_ctx_t *ctx, uint64_t addr, uint64_t *out) {
    return aio_heap_read_mem(ctx, addr, out, sizeof(uint64_t)) == sizeof(uint64_t) ? 0 : -1;
}

void *aio_heap_jemalloc_backend_init(aio_heap_ctx_t *ctx) {
    jemalloc_data_t *data = calloc(1, sizeof(*data));
    if (!data) return NULL;

    uint64_t arenas_addr = aio_heap_resolve_symbol(ctx, "arenas");
    if (!arenas_addr) arenas_addr = aio_heap_resolve_symbol(ctx, "je_arenas");

    if (arenas_addr) {
        uint64_t narenas;
        if (read_ptr(ctx, arenas_addr, &narenas) >= 0 && narenas > 0 && narenas < 4096) {
            data->arena_count = narenas;
            data->arenas = calloc(narenas, sizeof(jemalloc_arena_t *));
            for (size_t i = 0; i < narenas; i++) {
                uint64_t arena_ptr;
                if (read_ptr(ctx, arenas_addr + sizeof(uint64_t) + i * sizeof(uint64_t), &arena_ptr) < 0) break;
                if (!arena_ptr) continue;

                jemalloc_arena_t *arena = calloc(1, sizeof(*arena));
                arena->addr = arena_ptr;
                read_ptr(ctx, arena_ptr, &arena->bin_count);

                if (arena->bin_count > 0 && arena->bin_count < 256) {
                    arena->bins = calloc(arena->bin_count, sizeof(jemalloc_bin_t *));
                }
                data->arenas[i] = arena;
            }
        }
    }
    return data;
}

void aio_heap_jemalloc_backend_fini(void *data) {
    if (!data) return;
    jemalloc_data_t *d = data;
    for (size_t i = 0; i < d->arena_count; i++) {
        if (d->arenas[i]) {
            if (d->arenas[i]->bins) free(d->arenas[i]->bins);
            free(d->arenas[i]);
        }
    }
    free(d->arenas);
    free(d);
}

size_t aio_heap_jemalloc_arena_count(aio_heap_ctx_t *ctx) {
    jemalloc_data_t *data = ctx->backend_data;
    return data ? data->arena_count : 0;
}

aio_heap_arena_t *aio_heap_jemalloc_arena(aio_heap_ctx_t *ctx, size_t index) {
    jemalloc_data_t *data = ctx->backend_data;
    if (!data || index >= data->arena_count) return NULL;
    return (aio_heap_arena_t *)data->arenas[index];
}

uint64_t aio_heap_jemalloc_arena_addr(const aio_heap_arena_t *arena) {
    jemalloc_arena_t *a = (jemalloc_arena_t *)arena;
    return a ? a->addr : 0;
}

size_t aio_heap_jemalloc_arena_nbins(const aio_heap_arena_t *arena) {
    jemalloc_arena_t *a = (jemalloc_arena_t *)arena;
    return a ? a->bin_count : 0;
}

aio_heap_bin_t *aio_heap_jemalloc_bin(aio_heap_arena_t *arena, size_t bin_index) {
    jemalloc_arena_t *a = (jemalloc_arena_t *)arena;
    if (!a || bin_index >= a->bin_count) return NULL;
    return (aio_heap_bin_t *)a->bins[bin_index];
}

void aio_heap_jemalloc_iterate_bins(aio_heap_arena_t *arena, aio_heap_chunk_cb cb, void *user) {
    jemalloc_arena_t *a = (jemalloc_arena_t *)arena;
    if (!a || !a->bins) return;

    for (size_t i = 0; i < a->bin_count; i++) {
        jemalloc_bin_t *bin = a->bins[i];
        if (!bin) continue;

        aio_heap_chunk_t chunk = {0};
        chunk.addr = bin->addr;
        chunk.size = bin->reg_size;
        chunk.free = 0;
        chunk.mmap = 0;

        if (cb(&chunk, user) != 0) break;
    }
}

void aio_heap_jemalloc_iterate_extents(aio_heap_arena_t *arena, aio_heap_chunk_cb cb, void *user) {
    (void)arena; (void)cb; (void)user;
}

void aio_heap_jemalloc_iterate_tcache(aio_heap_ctx_t *ctx, aio_heap_chunk_cb cb, void *user) {
    (void)ctx; (void)cb; (void)user;
}

int aio_heap_jemalloc_collect_stats(aio_heap_ctx_t *ctx, aio_heap_stats_t *stats) {
    jemalloc_data_t *data = ctx->backend_data;
    if (!data || !stats) return -1;

    stats->total_arenas = data->arena_count;
    stats->total_chunks = 0;
    stats->total_bytes = 0;
    stats->free_chunks = 0;
    stats->free_bytes = 0;
    stats->largest_free = 0;
    stats->mmap_regions = 0;
    stats->mmap_bytes = 0;

    for (size_t i = 0; i < data->arena_count; i++) {
        jemalloc_arena_t *arena = data->arenas[i];
        if (!arena) continue;

        for (size_t b = 0; b < arena->bin_count; b++) {
            jemalloc_bin_t *bin = arena->bins[b];
            if (!bin) continue;

            stats->total_chunks += bin->reg_count;
            stats->total_bytes += bin->reg_count * bin->reg_size;

            if (b < 10) stats->fastbin_counts[b] += bin->reg_count;
            else if (b < 74) stats->smallbin_counts[b - 10] += bin->reg_count;
            else stats->largebin_counts[b - 74] += bin->reg_count;
        }
    }
    return 0;
}