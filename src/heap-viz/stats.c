#include <aio/aio.h>
#include <aio/heap.h>

extern int aio_heap_glibc_collect_stats(aio_heap_ctx_t *ctx, aio_heap_stats_t *stats);
extern int aio_heap_jemalloc_collect_stats(aio_heap_ctx_t *ctx, aio_heap_stats_t *stats);
extern int aio_heap_slab_collect_stats(aio_heap_ctx_t *ctx, aio_heap_stats_t *stats);

int aio_heap_collect_stats(aio_heap_ctx_t *ctx, aio_heap_stats_t *stats) {
    if (!ctx || !stats) return -1;

    switch (ctx->allocator) {
        case AIO_HEAP_ALLOC_GLIBC:
            return aio_heap_glibc_collect_stats(ctx, stats);
        case AIO_HEAP_ALLOC_JEMALLOC:
            return aio_heap_jemalloc_collect_stats(ctx, stats);
        case AIO_HEAP_ALLOC_SLAB:
            return aio_heap_slab_collect_stats(ctx, stats);
        default:
            return -1;
    }
}