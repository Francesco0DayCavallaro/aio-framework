#include <aio/aio.h>
#include <aio/heap.h>
#include <stdio.h>
#include <assert.h>

int main(void) {
    printf("Testing Heap Viz...\n");

    aio_heap_ctx_t *ctx = aio_heap_open_pid(1, AIO_HEAP_ALLOC_GLIBC);
    if (!ctx) {
        printf("[SKIP] No ptrace access (expected in test env)\n");
    } else {
        aio_heap_close(ctx);
        printf("[OK] Heap context open/close works\n");
    }

    ctx = aio_heap_open_core("/nonexistent", AIO_HEAP_ALLOC_GLIBC);
    assert(ctx == NULL);
    printf("[OK] Core open fails gracefully\n");

    ctx = aio_heap_open_vmcore("/nonexistent", NULL);
    assert(ctx == NULL);
    printf("[OK] VMCore open fails gracefully\n");

    aio_heap_stats_t *stats = aio_heap_stats_new();
    assert(stats != NULL);
    aio_heap_stats_free(stats);
    printf("[OK] Stats allocation works\n");

    printf("All heap tests passed!\n");
    return 0;
}