#include <aio/aio.h>
#include <aio/heap.h>

/* DWARF integration - stub implementation */
void *aio_heap_dwctx_init(aio_heap_ctx_t *ctx) { (void)ctx; return NULL; }
void aio_heap_dwctx_fini(void *dwctx) { (void)dwctx; }
size_t aio_heap_dw_offsetof(void *dwctx, const char *struct_name, const char *member) {
    (void)dwctx; (void)struct_name; (void)member; return 0;
}
size_t aio_heap_dw_sizeof(void *dwctx, const char *type_name) {
    (void)dwctx; (void)type_name; return 0;
}