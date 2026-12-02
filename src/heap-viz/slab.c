#include <aio/aio.h>
#include <aio/heap.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint64_t addr;
    int partial;
    int full;
    int free;
    size_t inuse;
    size_t objects;
} slab_slab_t;

typedef struct {
    char *name;
    size_t obj_size;
    uint64_t addr;
    slab_slab_t **slabs;
    size_t slab_count;
    unsigned int flags;
} slab_cache_t;

typedef struct {
    slab_cache_t **caches;
    size_t cache_count;
} slab_data_t;

static int read_ptr(aio_heap_ctx_t *ctx, uint64_t addr, uint64_t *out) {
    return aio_heap_read_mem(ctx, addr, out, sizeof(uint64_t)) == sizeof(uint64_t) ? 0 : -1;
}

static int read_int(aio_heap_ctx_t *ctx, uint64_t addr, int *out) {
    return aio_heap_read_mem(ctx, addr, out, sizeof(int)) == sizeof(int) ? 0 : -1;
}

static int read_size(aio_heap_ctx_t *ctx, uint64_t addr, size_t *out) {
    uint64_t val;
    int r = read_ptr(ctx, addr, &val);
    *out = (size_t)val;
    return r;
}

void *aio_heap_slab_backend_init(aio_heap_ctx_t *ctx) {
    slab_data_t *data = calloc(1, sizeof(*data));
    if (!data) return NULL;

    uint64_t slab_caches_addr = aio_heap_resolve_symbol(ctx, "slab_caches");
    if (!slab_caches_addr) slab_caches_addr = aio_heap_resolve_symbol(ctx, "kmalloc_caches");

    if (slab_caches_addr) {
        uint64_t list_head;
        if (read_ptr(ctx, slab_caches_addr, &list_head) >= 0 && list_head) {
            uint64_t next = list_head;
            size_t count = 0;
            while (next != slab_caches_addr && count < 10000) {
                count++;
                read_ptr(ctx, next + sizeof(uint64_t), &next);
            }
            data->cache_count = count;
            data->caches = calloc(count, sizeof(slab_cache_t *));

            size_t idx = 0;
            next = list_head;
            while (next != slab_caches_addr && idx < count) {
                slab_cache_t *cache = calloc(1, sizeof(*cache));
                cache->addr = next;

                char namebuf[64];
                uint64_t name_ptr;
                if (read_ptr(ctx, next + 0x20, &name_ptr) >= 0 && name_ptr) {
                    if (aio_heap_read_mem(ctx, name_ptr, namebuf, sizeof(namebuf) - 1) > 0) {
                        namebuf[sizeof(namebuf) - 1] = '\0';
                        cache->name = strdup(namebuf);
                    }
                }

                read_size(ctx, next + 0x30, &cache->obj_size);
                read_int(ctx, next + 0x38, &cache->flags);

                data->caches[idx++] = cache;
                read_ptr(ctx, next + sizeof(uint64_t), &next);
            }
        }
    }
    return data;
}

void aio_heap_slab_backend_fini(void *data) {
    if (!data) return;
    slab_data_t *d = data;
    for (size_t i = 0; i < d->cache_count; i++) {
        if (d->caches[i]) {
            if (d->caches[i]->name) free(d->caches[i]->name);
            if (d->caches[i]->slabs) free(d->caches[i]->slabs);
            free(d->caches[i]);
        }
    }
    free(d->caches);
    free(d);
}

aio_heap_cache_t *aio_heap_slab_find_cache(aio_heap_ctx_t *ctx, const char *name) {
    slab_data_t *data = ctx->backend_data;
    if (!data) return NULL;
    for (size_t i = 0; i < data->cache_count; i++) {
        if (data->caches[i] && data->caches[i]->name && strcmp(data->caches[i]->name, name) == 0) {
            return (aio_heap_cache_t *)data->caches[i];
        }
    }
    return NULL;
}

void aio_heap_slab_iterate_caches(aio_heap_ctx_t *ctx, aio_heap_cache_cb cb, void *user) {
    slab_data_t *data = ctx->backend_data;
    if (!data) return;
    for (size_t i = 0; i < data->cache_count; i++) {
        if (data->caches[i] && cb((aio_heap_cache_t *)data->caches[i], user) != 0) break;
    }
}

const char *aio_heap_cache_name(const aio_heap_cache_t *cache) {
    slab_cache_t *c = (slab_cache_t *)cache;
    return c ? c->name : NULL;
}

size_t aio_heap_cache_object_size(const aio_heap_cache_t *cache) {
    slab_cache_t *c = (slab_cache_t *)cache;
    return c ? c->obj_size : 0;
}

size_t aio_heap_cache_slab_order(const aio_heap_cache_t *cache) {
    (void)cache;
    return 0;
}

unsigned int aio_heap_cache_flags(const aio_heap_cache_t *cache) {
    slab_cache_t *c = (slab_cache_t *)cache;
    return c ? c->flags : 0;
}

uint64_t aio_heap_cache_addr(const aio_heap_cache_t *cache) {
    slab_cache_t *c = (slab_cache_t *)cache;
    return c ? c->addr : 0;
}

void aio_heap_cache_iterate_slabs(aio_heap_cache_t *cache, aio_heap_slab_cb cb, void *user) {
    slab_cache_t *c = (slab_cache_t *)cache;
    if (!c || !c->slabs) return;

    for (size_t i = 0; i < c->slab_count; i++) {
        slab_slab_t *slab = c->slabs[i];
        if (!slab) continue;

        aio_heap_slab_t slab_info = {0};
        slab_info.addr = slab->addr;
        slab_info.partial = slab->partial;
        slab_info.full = slab->full;
        slab_info.free = slab->free;
        slab_info.inuse = slab->inuse;
        slab_info.objects = slab->objects;

        if (cb(&slab_info, user) != 0) break;
    }
}

uint64_t aio_heap_slab_addr(const aio_heap_slab_t *slab) {
    slab_slab_t *s = (slab_slab_t *)slab;
    return s ? s->addr : 0;
}

int aio_heap_slab_is_partial(const aio_heap_slab_t *slab) {
    slab_slab_t *s = (slab_slab_t *)slab;
    return s ? s->partial : 0;
}

int aio_heap_slab_is_full(const aio_heap_slab_t *slab) {
    slab_slab_t *s = (slab_slab_t *)slab;
    return s ? s->full : 0;
}

int aio_heap_slab_is_free(const aio_heap_slab_t *slab) {
    slab_slab_t *s = (slab_slab_t *)slab;
    return s ? s->free : 0;
}

size_t aio_heap_slab_inuse(const aio_heap_slab_t *slab) {
    slab_slab_t *s = (slab_slab_t *)slab;
    return s ? s->inuse : 0;
}

size_t aio_heap_slab_objects(const aio_heap_slab_t *slab) {
    slab_slab_t *s = (slab_slab_t *)slab;
    return s ? s->objects : 0;
}

void aio_heap_slab_iterate_objects(aio_heap_slab_t *slab, aio_heap_object_cb cb, void *user) {
    slab_slab_t *s = (slab_slab_t *)slab;
    if (!s) return;

    for (size_t i = 0; i < s->objects; i++) {
        aio_heap_object_t obj = {0};
        obj.addr = s->addr + i * 16;
        obj.free = 0;
        obj.freelist_next = 0;

        if (cb(&obj, user) != 0) break;
    }
}

uint64_t aio_heap_object_addr(const aio_heap_object_t *obj) {
    return obj ? obj->addr : 0;
}

int aio_heap_object_is_free(const aio_heap_object_t *obj) {
    return obj ? obj->free : 0;
}

uint64_t aio_heap_object_freelist_next(const aio_heap_object_t *obj) {
    return obj ? obj->freelist_next : 0;
}

void aio_heap_slab_iterate_cpu_slabs(aio_heap_cache_t *cache, aio_heap_slab_cb cb, void *user) {
    (void)cache; (void)cb; (void)user;
}

int aio_heap_slab_collect_stats(aio_heap_ctx_t *ctx, aio_heap_stats_t *stats) {
    slab_data_t *data = ctx->backend_data;
    if (!data || !stats) return -1;

    stats->total_arenas = data->cache_count;
    stats->total_chunks = 0;
    stats->total_bytes = 0;
    stats->free_chunks = 0;
    stats->free_bytes = 0;
    stats->largest_free = 0;
    stats->mmap_regions = 0;
    stats->mmap_bytes = 0;

    for (size_t i = 0; i < data->cache_count; i++) {
        slab_cache_t *cache = data->caches[i];
        if (!cache) continue;

        stats->total_chunks += cache->slab_count;
        stats->total_bytes += cache->slab_count * cache->obj_size;
        stats->free_chunks += cache->free;
        stats->free_bytes += cache->free * cache->obj_size;
        stats->mmap_regions += cache->slab_count;

        if (cache->obj_size > stats->largest_free) stats->largest_free = cache->obj_size;
    }
    return 0;
}