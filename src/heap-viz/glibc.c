#include <aio/aio.h>
#include <aio/heap.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

typedef struct {
    uint64_t addr;
    size_t size;
    uint64_t fd;
    uint64_t bk;
    int free;
    int mmap;
    int is_arena;
} glibc_chunk_t;

typedef struct {
    uint64_t addr;
    glibc_chunk_t *chunks;
    size_t chunk_count;
    size_t capacity;
    glibc_chunk_t **bins[128];
    size_t bin_counts[128];
    uint64_t top;
    uint64_t last_remainder;
} glibc_arena_t;

typedef struct {
    glibc_arena_t **arenas;
    size_t arena_count;
    size_t arena_capacity;
    int is_64bit;
} glibc_data_t;

static int read_ptr(aio_heap_ctx_t *ctx, uint64_t addr, uint64_t *out) {
    return aio_heap_read_mem(ctx, addr, out, sizeof(uint64_t)) == sizeof(uint64_t) ? 0 : -1;
}

static int read_size(aio_heap_ctx_t *ctx, uint64_t addr, size_t *out) {
    uint64_t val;
    int r = read_ptr(ctx, addr, &val);
    *out = (size_t)val;
    return r;
}

static glibc_chunk_t *arena_add_chunk(glibc_arena_t *arena, uint64_t addr, size_t size, int free, int mmap) {
    if (arena->chunk_count >= arena->capacity) {
        arena->capacity = arena->capacity ? arena->capacity * 2 : 256;
        arena->chunks = realloc(arena->chunks, arena->capacity * sizeof(glibc_chunk_t));
    }
    glibc_chunk_t *c = &arena->chunks[arena->chunk_count++];
    c->addr = addr;
    c->size = size;
    c->free = free;
    c->mmap = mmap;
    c->is_arena = 0;
    c->fd = c->bk = 0;
    return c;
}

static int walk_chunks(aio_heap_ctx_t *ctx, glibc_arena_t *arena, uint64_t heap_base, uint64_t heap_end) {
    uint64_t addr = heap_base;
    while (addr + sizeof(size_t) * 2 <= heap_end) {
        size_t prev_size, size;
        if (read_size(ctx, addr, &prev_size) < 0) break;
        if (read_size(ctx, addr + sizeof(size_t), &size) < 0) break;

        int free = (size & 1) == 0;
        int mmap = (size & 2) != 0;
        size_t chunk_size = size & ~7;

        if (chunk_size < 2 * sizeof(size_t) || chunk_size > heap_end - addr) break;

        glibc_chunk_t *c = arena_add_chunk(arena, addr, chunk_size, free, mmap);
        if (!c) return -1;

        if (free && chunk_size >= 2 * sizeof(uint64_t)) {
            read_ptr(ctx, addr + 2 * sizeof(size_t), &c->fd);
            read_ptr(ctx, addr + 2 * sizeof(size_t) + sizeof(uint64_t), &c->bk);
        }

        addr += chunk_size;
    }
    return 0;
}

static int find_bins(aio_heap_ctx_t *ctx, glibc_arena_t *arena) {
    uint64_t bins_addr = arena->addr + 0x100;
    for (int i = 0; i < 128; i++) {
        uint64_t fd, bk;
        if (read_ptr(ctx, bins_addr + i * 2 * sizeof(uint64_t), &fd) < 0) break;
        if (read_ptr(ctx, bins_addr + i * 2 * sizeof(uint64_t) + sizeof(uint64_t), &bk) < 0) break;

        if (fd == bins_addr + i * 2 * sizeof(uint64_t) && bk == bins_addr + i * 2 * sizeof(uint64_t)) {
            continue;
        }

        size_t count = 0;
        uint64_t cur = fd;
        while (cur != bins_addr + i * 2 * sizeof(uint64_t) && count < 10000) {
            count++;
            uint64_t next_fd;
            if (read_ptr(ctx, cur + 2 * sizeof(size_t), &next_fd) < 0) break;
            cur = next_fd;
        }
        arena->bin_counts[i] = count;
    }
    return 0;
}

void *aio_heap_glibc_backend_init(aio_heap_ctx_t *ctx) {
    glibc_data_t *data = calloc(1, sizeof(*data));
    if (!data) return NULL;

    data->is_64bit = 1;

    uint64_t main_arena_addr = aio_heap_resolve_symbol(ctx, "main_arena");
    if (!main_arena_addr) main_arena_addr = aio_heap_resolve_symbol(ctx, "__main_arena");

    if (main_arena_addr) {
        glibc_arena_t *arena = calloc(1, sizeof(*arena));
        arena->addr = main_arena_addr;
        read_ptr(ctx, main_arena_addr, &arena->top);
        read_ptr(ctx, main_arena_addr + sizeof(uint64_t), &arena->last_remainder);

        uint64_t heap_info;
        if (read_ptr(ctx, main_arena_addr + 0x18, &heap_info) >= 0 && heap_info) {
            uint64_t heap_base, heap_end;
            read_ptr(ctx, heap_info + 0x10, &heap_base);
            read_ptr(ctx, heap_info + 0x18, &heap_end);
            walk_chunks(ctx, arena, heap_base, heap_end);
            find_bins(ctx, arena);
        }

        data->arena_capacity = 16;
        data->arenas = calloc(data->arena_capacity, sizeof(glibc_arena_t *));
        data->arenas[data->arena_count++] = arena;
    }

    return data;
}

void aio_heap_glibc_backend_fini(void *data) {
    if (!data) return;
    glibc_data_t *d = data;
    for (size_t i = 0; i < d->arena_count; i++) {
        if (d->arenas[i]->chunks) free(d->arenas[i]->chunks);
        free(d->arenas[i]);
    }
    free(d->arenas);
    free(d);
}

aio_heap_arena_t *aio_heap_glibc_main_arena(aio_heap_ctx_t *ctx) {
    glibc_data_t *data = ctx->backend_data;
    if (!data || data->arena_count == 0) return NULL;
    return (aio_heap_arena_t *)data->arenas[0];
}

aio_heap_arena_t *aio_heap_glibc_thread_arena(aio_heap_ctx_t *ctx, size_t index) {
    glibc_data_t *data = ctx->backend_data;
    if (!data || index >= data->arena_count) return NULL;
    return (aio_heap_arena_t *)data->arenas[index];
}

size_t aio_heap_glibc_arena_count(aio_heap_ctx_t *ctx) {
    glibc_data_t *data = ctx->backend_data;
    return data ? data->arena_count : 0;
}

void aio_heap_glibc_iterate_arenas(aio_heap_ctx_t *ctx, aio_heap_arena_cb cb, void *user) {
    glibc_data_t *data = ctx->backend_data;
    if (!data) return;
    for (size_t i = 0; i < data->arena_count; i++) {
        if (cb((aio_heap_arena_t *)data->arenas[i], user) != 0) break;
    }
}

aio_heap_bin_t *aio_heap_glibc_get_bin(aio_heap_arena_t *arena, aio_heap_glibc_bin_type_t type, size_t idx) {
    glibc_arena_t *a = (glibc_arena_t *)arena;
    if (type == AIO_HEAP_GLIBC_BIN_FAST && idx < 10) {
        return (aio_heap_bin_t *)(uintptr_t)(idx + 1);
    }
    if (type == AIO_HEAP_GLIBC_BIN_UNSORTED && idx == 0) return (aio_heap_bin_t *)1;
    if (type == AIO_HEAP_GLIBC_BIN_SMALL && idx < 64) return (aio_heap_bin_t *)(uintptr_t)(idx + 2);
    if (type == AIO_HEAP_GLIBC_BIN_LARGE && idx < 64) return (aio_heap_bin_t *)(uintptr_t)(idx + 66);
    return NULL;
}

void aio_heap_glibc_iterate_bin(aio_heap_bin_t *bin, aio_heap_chunk_cb cb, void *user) {
    (void)bin; (void)cb; (void)user;
}

void aio_heap_glibc_iterate_fastbin(aio_heap_arena_t *arena, size_t idx, aio_heap_chunk_cb cb, void *user) {
    (void)arena; (void)idx; (void)cb; (void)user;
}

void aio_heap_glibc_iterate_tcache(aio_heap_arena_t *arena, aio_heap_chunk_cb cb, void *user) {
    (void)arena; (void)cb; (void)user;
}

aio_heap_chunk_t *aio_heap_glibc_top_chunk(aio_heap_arena_t *arena) {
    glibc_arena_t *a = (glibc_arena_t *)arena;
    static aio_heap_chunk_t chunk;
    chunk.addr = a->top;
    return &chunk;
}

void aio_heap_glibc_iterate_mmap(aio_heap_arena_t *arena, aio_heap_chunk_cb cb, void *user) {
    (void)arena; (void)cb; (void)user;
}

int aio_heap_glibc_collect_stats(aio_heap_ctx_t *ctx, aio_heap_stats_t *stats) {
    glibc_data_t *data = ctx->backend_data;
    if (!data) return -1;

    for (size_t i = 0; i < data->arena_count; i++) {
        glibc_arena_t *arena = data->arenas[i];
        stats->total_arenas++;
        stats->total_chunks += arena->chunk_count;
        for (size_t j = 0; j < arena->chunk_count; j++) {
            glibc_chunk_t *c = &arena->chunks[j];
            stats->total_bytes += c->size;
            if (c->free) {
                stats->free_chunks++;
                stats->free_bytes += c->size;
                if (c->size > stats->largest_free) stats->largest_free = c->size;
            }
            if (c->mmap) {
                stats->mmap_regions++;
                stats->mmap_bytes += c->size;
            }
        }
        for (int b = 0; b < 10; b++) stats->fastbin_counts[b] = arena->bin_counts[b];
        for (int b = 0; b < 64; b++) {
            stats->smallbin_counts[b] = arena->bin_counts[b + 2];
            stats->largebin_counts[b] = arena->bin_counts[b + 66];
        }
    }
    return 0;
}