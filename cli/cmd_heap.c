#include <aio/aio.h>
#include <aio/heap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>

static void print_usage(const char *prog) {
    fprintf(stderr, "Usage: %s heap [options]\n", prog);
    fprintf(stderr, "\nAnalyze heap (glibc/jemalloc/slab)\n\n");
    fprintf(stderr, "Source (one required):\n");
    fprintf(stderr, "  -p, --pid PID        Attach to live process\n");
    fprintf(stderr, "  -c, --core FILE      Analyze ELF coredump\n");
    fprintf(stderr, "  -k, --vmcore FILE    Analyze kernel vmcore\n");
    fprintf(stderr, "  -v, --vmlinux FILE   vmlinux path (for vmcore)\n");
    fprintf(stderr, "\nAllocator:\n");
    fprintf(stderr, "  -a, --allocator TYPE  glibc, jemalloc, slab (default: glibc)\n");
    fprintf(stderr, "\nOutput:\n");
    fprintf(stderr, "  -f, --format FMT     json, graphml, summary, raw (default: summary)\n");
    fprintf(stderr, "  -o, --output FILE    Output file (default: stdout)\n");
    fprintf(stderr, "  --pretty             Pretty print JSON/GraphML\n");
    fprintf(stderr, "  --include-data       Include chunk/user data\n");
    fprintf(stderr, "  --data-limit N       Max bytes per chunk\n");
    fprintf(stderr, "\nFilters:\n");
    fprintf(stderr, "  -C, --cache NAME     Slab cache name\n");
    fprintf(stderr, "  -A, --arena INDEX    Arena index\n");
    fprintf(stderr, "  -B, --bin TYPE,IDX   Bin (fast,0 unsorted,0 small,1 large,2)\n");
    fprintf(stderr, "  -h, --help           Show this help\n");
}

static aio_heap_allocator_t parse_allocator(const char *s) {
    if (strcmp(s, "glibc") == 0) return AIO_HEAP_ALLOC_GLIBC;
    if (strcmp(s, "jemalloc") == 0) return AIO_HEAP_ALLOC_JEMALLOC;
    if (strcmp(s, "slab") == 0) return AIO_HEAP_ALLOC_SLAB;
    return (aio_heap_allocator_t)-1;
}

static aio_heap_format_t parse_format(const char *s) {
    if (strcmp(s, "json") == 0) return AIO_HEAP_FMT_JSON;
    if (strcmp(s, "graphml") == 0) return AIO_HEAP_FMT_GRAPHML;
    if (strcmp(s, "summary") == 0) return AIO_HEAP_FMT_SUMMARY;
    if (strcmp(s, "raw") == 0) return AIO_HEAP_FMT_RAW;
    return (aio_heap_format_t)-1;
}

int cmd_heap(int argc, char **argv) {
    static struct option long_opts[] = {
        {"pid",          required_argument, 0, 'p'},
        {"core",         required_argument, 0, 'c'},
        {"vmcore",       required_argument, 0, 'k'},
        {"vmlinux",      required_argument, 0, 'v'},
        {"allocator",    required_argument, 0, 'a'},
        {"format",       required_argument, 0, 'f'},
        {"output",       required_argument, 0, 'o'},
        {"pretty",       no_argument,       0, 1000},
        {"include-data", no_argument,       0, 1001},
        {"data-limit",   required_argument, 0, 1002},
        {"cache",        required_argument, 0, 'C'},
        {"arena",        required_argument, 0, 'A'},
        {"bin",          required_argument, 0, 'B'},
        {"help",         no_argument,       0, 'h'},
        {0, 0, 0, 0}
    };

    aio_heap_allocator_t allocator = AIO_HEAP_ALLOC_GLIBC;
    aio_heap_format_t format = AIO_HEAP_FMT_SUMMARY;
    const char *output_file = NULL;
    const char *pid_str = NULL, *core_file = NULL, *vmcore_file = NULL, *vmlinux_file = NULL;
    const char *cache_name = NULL;
    size_t arena_index = 0;
    aio_heap_glibc_bin_type_t bin_type = AIO_HEAP_GLIBC_BIN_UNSORTED;
    size_t bin_index = 0;
    int pretty = 0, include_data = 0;
    size_t data_limit = 0;

    int opt;
    while ((opt = getopt_long(argc, argv, "p:c:k:v:a:f:o:C:A:B:h", long_opts, NULL)) != -1) {
        switch (opt) {
            case 'p': pid_str = optarg; break;
            case 'c': core_file = optarg; break;
            case 'k': vmcore_file = optarg; break;
            case 'v': vmlinux_file = optarg; break;
            case 'a': allocator = parse_allocator(optarg); break;
            case 'f': format = parse_format(optarg); break;
            case 'o': output_file = optarg; break;
            case 1000: pretty = 1; break;
            case 1001: include_data = 1; break;
            case 1002: data_limit = strtoull(optarg, NULL, 10); break;
            case 'C': cache_name = optarg; break;
            case 'A': arena_index = strtoull(optarg, NULL, 10); break;
            case 'B': {
                char *comma = strchr(optarg, ',');
                if (!comma) { fprintf(stderr, "Invalid bin format: %s (use type,index)\n", optarg); return 1; }
                *comma = '\0';
                if (strcmp(optarg, "fast") == 0) bin_type = AIO_HEAP_GLIBC_BIN_FAST;
                else if (strcmp(optarg, "unsorted") == 0) bin_type = AIO_HEAP_GLIBC_BIN_UNSORTED;
                else if (strcmp(optarg, "small") == 0) bin_type = AIO_HEAP_GLIBC_BIN_SMALL;
                else if (strcmp(optarg, "large") == 0) bin_type = AIO_HEAP_GLIBC_BIN_LARGE;
                else { fprintf(stderr, "Unknown bin type: %s\n", optarg); return 1; }
                bin_index = strtoull(comma + 1, NULL, 10);
                break;
            }
            case 'h': print_usage(argv[0]); return 0;
            default: print_usage(argv[0]); return 1;
        }
    }

    if (!pid_str && !core_file && !vmcore_file) {
        fprintf(stderr, "Error: One of --pid, --core, or --vmcore required\n");
        print_usage(argv[0]);
        return 1;
    }

    aio_heap_ctx_t *ctx = NULL;
    if (pid_str) {
        pid_t pid = (pid_t)strtoul(pid_str, NULL, 10);
        ctx = aio_heap_open_pid(pid, allocator);
    } else if (core_file) {
        ctx = aio_heap_open_core(core_file, allocator);
    } else if (vmcore_file) {
        ctx = aio_heap_open_vmcore(vmcore_file, vmlinux_file);
    }

    if (!ctx) {
        fprintf(stderr, "Error opening context: %s\n", aio_heap_strerror(aio_heap_last_error(ctx)));
        return 1;
    }

    aio_heap_output_opts_t opts = aio_heap_default_output_opts;
    opts.format = format;
    opts.out = output_file ? fopen(output_file, "w") : stdout;
    opts.pretty = pretty;
    opts.include_data = include_data;
    opts.data_limit = data_limit;

    if (!opts.out) {
        fprintf(stderr, "Error: Cannot open output file: %s\n", output_file);
        aio_heap_close(ctx);
        return 1;
    }

    aio_heap_stats_t *stats = aio_heap_stats_new();
    if (aio_heap_collect_stats(ctx, stats) == 0) {
        aio_heap_dump_stats(stats, &opts);
    }
    aio_heap_stats_free(stats);

    if (allocator == AIO_HEAP_ALLOC_GLIBC) {
        if (bin_type != AIO_HEAP_GLIBC_BIN_UNSORTED || bin_index != 0) {
            aio_heap_arena_t *arena = (arena_index == 0) ? aio_heap_glibc_main_arena(ctx) : aio_heap_glibc_thread_arena(ctx, arena_index);
            if (arena) {
                aio_heap_bin_t *bin = aio_heap_glibc_get_bin(arena, bin_type, bin_index);
                if (bin) {
                    aio_heap_glibc_iterate_bin(bin, [](aio_heap_chunk_t *chunk, void *user) {
                        aio_heap_output_opts_t *o = user;
                        fprintf(o->out, "Chunk: addr=0x%lx size=%zu free=%d mmap=%d\n",
                                aio_heap_chunk_addr(chunk), aio_heap_chunk_size(chunk),
                                aio_heap_chunk_is_free(chunk), aio_heap_chunk_is_mmap(chunk));
                        return 0;
                    }, &opts);
                }
            }
        } else if (arena_index > 0) {
            aio_heap_arena_t *arena = aio_heap_glibc_thread_arena(ctx, arena_index);
            if (arena) aio_heap_dump_arena(arena, &opts);
        } else {
            size_t n = aio_heap_glibc_arena_count(ctx);
            for (size_t i = 0; i < n; i++) {
                aio_heap_arena_t *arena = (i == 0) ? aio_heap_glibc_main_arena(ctx) : aio_heap_glibc_thread_arena(ctx, i);
                if (arena) aio_heap_dump_arena(arena, &opts);
            }
        }
    } else if (allocator == AIO_HEAP_ALLOC_JEMALLOC) {
        if (arena_index > 0) {
            aio_heap_arena_t *arena = aio_heap_jemalloc_arena(ctx, arena_index);
            if (arena) aio_heap_dump_arena(arena, &opts);
        } else {
            size_t n = aio_heap_jemalloc_arena_count(ctx);
            for (size_t i = 0; i < n; i++) {
                aio_heap_arena_t *arena = aio_heap_jemalloc_arena(ctx, i);
                if (arena) aio_heap_dump_arena(arena, &opts);
            }
        }
    } else if (allocator == AIO_HEAP_ALLOC_SLAB) {
        if (cache_name) {
            aio_heap_cache_t *cache = aio_heap_slab_find_cache(ctx, cache_name);
            if (cache) aio_heap_dump_cache(cache, &opts);
        } else {
            aio_heap_slab_iterate_caches(ctx, [](aio_heap_cache_t *cache, void *user) {
                aio_heap_output_opts_t *o = user;
                aio_heap_dump_cache(cache, o);
                return 0;
            }, &opts);
        }
    }

    if (opts.out != stdout) fclose(opts.out);
    aio_heap_close(ctx);
    return 0;
}