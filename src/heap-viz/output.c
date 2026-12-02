#include <aio/aio.h>
#include <aio/heap.h>
#include <stdio.h>
#include <json-c/json.h>

int aio_heap_output_json(const aio_heap_output_opts_t *opts, const char *key, const char *val) {
    if (!opts || opts->format != AIO_HEAP_FMT_JSON || !opts->out) return -1;
    fprintf(opts->out, "\"%s\": \"%s\"", key, val);
    return 0;
}

int aio_heap_output_graphml(const aio_heap_output_opts_t *opts, const char *data) {
    if (!opts || opts->format != AIO_HEAP_FMT_GRAPHML || !opts->out) return -1;
    fprintf(opts->out, "%s", data);
    return 0;
}

int aio_heap_output_summary(const aio_heap_output_opts_t *opts, const char *data) {
    if (!opts || opts->format != AIO_HEAP_FMT_SUMMARY || !opts->out) return -1;
    fprintf(opts->out, "%s", data);
    return 0;
}

int aio_heap_dump_arena(aio_heap_arena_t *arena, const aio_heap_output_opts_t *opts) {
    (void)arena; (void)opts;
    return 0;
}

int aio_heap_dump_cache(aio_heap_cache_t *cache, const aio_heap_output_opts_t *opts) {
    (void)cache; (void)opts;
    return 0;
}

int aio_heap_dump_stats(aio_heap_stats_t *stats, const aio_heap_output_opts_t *opts) {
    if (!stats || !opts || !opts->out) return -1;

    FILE *out = opts->out ? opts->out : stdout;

    if (opts->format == AIO_HEAP_FMT_JSON) {
        json_object *obj = json_object_new_object();
        json_object_object_add(obj, "total_arenas", json_object_new_int64(stats->total_arenas));
        json_object_object_add(obj, "total_chunks", json_object_new_int64(stats->total_chunks));
        json_object_object_add(obj, "free_chunks", json_object_new_int64(stats->free_chunks));
        json_object_object_add(obj, "total_bytes", json_object_new_int64(stats->total_bytes));
        json_object_object_add(obj, "free_bytes", json_object_new_int64(stats->free_bytes));
        json_object_object_add(obj, "largest_free", json_object_new_int64(stats->largest_free));
        json_object_object_add(obj, "mmap_regions", json_object_new_int64(stats->mmap_regions));
        json_object_object_add(obj, "mmap_bytes", json_object_new_int64(stats->mmap_bytes));

        json_object *fastbins = json_object_new_array();
        for (int i = 0; i < 10; i++)
            json_object_array_add(fastbins, json_object_new_int64(stats->fastbin_counts[i]));
        json_object_object_add(obj, "fastbin_counts", fastbins);

        json_object *smallbins = json_object_new_array();
        for (int i = 0; i < 64; i++)
            json_object_array_add(smallbins, json_object_new_int64(stats->smallbin_counts[i]));
        json_object_object_add(obj, "smallbin_counts", smallbins);

        json_object *largebins = json_object_new_array();
        for (int i = 0; i < 64; i++)
            json_object_array_add(largebins, json_object_new_int64(stats->largebin_counts[i]));
        json_object_object_add(obj, "largebin_counts", largebins);

        const char *json_str = json_object_to_json_string_ext(obj, opts->pretty ? JSON_C_TO_STRING_PRETTY : JSON_C_TO_STRING_COMPACT);
        fprintf(out, "%s", json_str);
        json_object_put(obj);
    } else {
        fprintf(out, "Heap Stats:\n");
        fprintf(out, "  Arenas: %zu\n", stats->total_arenas);
        fprintf(out, "  Chunks: %zu (free: %zu)\n", stats->total_chunks, stats->free_chunks);
        fprintf(out, "  Bytes: %zu (free: %zu)\n", stats->total_bytes, stats->free_bytes);
        fprintf(out, "  Largest free: %zu\n", stats->largest_free);
        fprintf(out, "  Mmap regions: %zu (%zu bytes)\n", stats->mmap_regions, stats->mmap_bytes);
    }
    return 0;
}