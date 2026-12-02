#define _GNU_SOURCE
#include <aio/aio.h>
#include <aio/gui.h>
#include <aio/elf.h>
#include <aio/triage.h>
#include <aio/heap.h>
#include <aio/shellcode.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <signal.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <errno.h>
#include <pthread.h>
#include <json-c/json.h>

/* Forward declarations for callback functions */
static int heap_bin_chunk_cb(aio_heap_chunk_t *chunk, void *user);
static int heap_slab_cache_cb(aio_heap_cache_t *cache, void *user);

#define MAX_CLIENTS 64
#define BUFFER_SIZE 16384

struct aio_gui_server {
    int server_fd;
    uint16_t port;
    char bind_addr[64];
    int running;
    pthread_t thread;
    aio_gui_config_t config;
};

#include "gui_assets.h"

static const char *get_mime_type(const char *path) {
    const char *ext = strrchr(path, '.');
    if (!ext) return "application/octet-stream";
    if (strcmp(ext, ".html") == 0) return "text/html; charset=utf-8";
    if (strcmp(ext, ".js") == 0) return "application/javascript; charset=utf-8";
    if (strcmp(ext, ".css") == 0) return "text/css; charset=utf-8";
    if (strcmp(ext, ".json") == 0) return "application/json; charset=utf-8";
    if (strcmp(ext, ".wasm") == 0) return "application/wasm";
    if (strcmp(ext, ".png") == 0) return "image/png";
    if (strcmp(ext, ".svg") == 0) return "image/svg+xml";
    return "application/octet-stream";
}

static void send_response(int client_fd, int status, const char *content_type, const void *body, size_t body_len) {
    char header[512];
    int header_len = snprintf(header, sizeof(header),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "Access-Control-Allow-Origin: *\r\n"
        "\r\n",
        status,
        status == 200 ? "OK" : (status == 404 ? "Not Found" : "Internal Server Error"),
        content_type, body_len);
    write(client_fd, header, header_len);
    if (body && body_len > 0) write(client_fd, body, body_len);
}

static void send_json_obj(int client_fd, int status, json_object *obj) {
    const char *json_str = json_object_to_json_string_ext(obj, JSON_C_TO_STRING_PRETTY);
    send_response(client_fd, status, "application/json", json_str, strlen(json_str));
    json_object_put(obj);
}

static void send_json(int client_fd, int status, const char *json) {
    send_response(client_fd, status, "application/json", json, strlen(json));
}

static void send_error(int client_fd, int status, const char *msg) {
    json_object *obj = json_object_new_object();
    json_object_object_add(obj, "error", json_object_new_string(msg));
    send_json_obj(client_fd, status, obj);
}

static void handle_static(int client_fd, const char *path) {
    if (strcmp(path, "/") == 0 || strcmp(path, "/index.html") == 0) {
        send_response(client_fd, 200, "text/html; charset=utf-8", gui_index_html, gui_index_html_len);
    } else if (strcmp(path, "/app.js") == 0) {
        send_response(client_fd, 200, "application/javascript", gui_app_js, gui_app_js_len);
    } else if (strcmp(path, "/style.css") == 0) {
        send_response(client_fd, 200, "text/css", gui_style_css, gui_style_css_len);
    } else {
        send_error(client_fd, 404, "Not found");
    }
}

/* ============================================================================
 * API: ELF Stub
 * ==========================================================================*/
static void handle_api_elf_stub(int client_fd, const char *body) {
    json_object *req = json_tokener_parse(body);
    if (!req) { send_error(client_fd, 400, "Invalid JSON"); return; }

    const char *arch_str = "x86_64";
    const char *output = "freestanding.elf";
    int strip = 1;
    int inspect = 0;

    json_object *val;
    if (json_object_object_get_ex(req, "arch", &val)) arch_str = json_object_get_string(val);
    if (json_object_object_get_ex(req, "output", &val)) output = json_object_get_string(val);
    if (json_object_object_get_ex(req, "strip", &val)) strip = json_object_get_boolean(val);
    if (json_object_object_get_ex(req, "inspect", &val)) inspect = json_object_get_boolean(val);

    aio_elf_stub_arch_t arch = (strcmp(arch_str, "aarch64") == 0) ? AIO_ELF_STUB_AARCH64 : AIO_ELF_STUB_X86_64;

    aio_elf_stub_config_t cfg = {
        .arch = arch,
        .output_path = output,
        .strip = strip,
        .inspect = inspect
    };

    aio_error_t err = aio_elf_stub_generate(&cfg);
    json_object_put(req);

    json_object *resp = json_object_new_object();
    json_object_object_add(resp, "status", json_object_new_string(err == AIO_OK ? "ok" : "error"));
    if (err == AIO_OK) {
        json_object_object_add(resp, "output", json_object_new_string(output));
    } else {
        json_object_object_add(resp, "message", json_object_new_string(aio_strerror(err)));
    }
    send_json_obj(client_fd, err == AIO_OK ? 200 : 500, resp);
}

/* ============================================================================
 * API: Ghidra Triage
 * ==========================================================================*/
static void handle_api_triage(int client_fd, const char *body) {
    json_object *req = json_tokener_parse(body);
    if (!req) { send_error(client_fd, 400, "Invalid JSON"); return; }

    const char *binary = NULL;
    const char *output_dir = ".";
    const char *ghidra_install = NULL;
    int timeout = 300;

    json_object *val;
    if (json_object_object_get_ex(req, "binary", &val)) binary = json_object_get_string(val);
    if (json_object_object_get_ex(req, "output_dir", &val)) output_dir = json_object_get_string(val);
    if (json_object_object_get_ex(req, "ghidra_install", &val)) ghidra_install = json_object_get_string(val);
    if (json_object_object_get_ex(req, "timeout", &val)) timeout = json_object_get_int(val);

    if (!binary) {
        json_object_put(req);
        send_error(client_fd, 400, "binary path required");
        return;
    }

    aio_triage_config_t cfg = {
        .binary_path = binary,
        .output_dir = output_dir,
        .ghidra_install = ghidra_install,
        .delete_project = 1,
        .timeout_sec = timeout
    };

    aio_triage_result_t *result = NULL;
    aio_error_t err = aio_triage_run(&cfg, &result);
    json_object_put(req);

    json_object *resp = json_object_new_object();
    if (err != AIO_OK) {
        json_object_object_add(resp, "status", json_object_new_string("error"));
        json_object_object_add(resp, "message", json_object_new_string(aio_strerror(err)));
        send_json_obj(client_fd, 500, resp);
        return;
    }

    json_object_object_add(resp, "status", json_object_new_string("ok"));

    /* Metadata */
    json_object *meta = json_object_new_object();
    json_object_object_add(meta, "architecture", json_object_new_string(result->metadata.architecture ?: ""));
    json_object_object_add(meta, "endianness", json_object_new_string(result->metadata.endianness ?: ""));
    json_object_object_add(meta, "entry_point", json_object_new_string(result->metadata.entry_point ?: ""));
    json_object_object_add(resp, "metadata", meta);

    /* Segments */
    json_object *segments = json_object_new_array();
    for (size_t i = 0; i < result->segments_count; i++) {
        json_object *seg = json_object_new_object();
        json_object_object_add(seg, "name", json_object_new_string(result->segments[i].name ?: ""));
        json_object_object_add(seg, "start", json_object_new_int64(result->segments[i].start));
        json_object_object_add(seg, "end", json_object_new_int64(result->segments[i].end));
        json_object_object_add(seg, "size", json_object_new_int64(result->segments[i].size));
        json_object_object_add(seg, "read", json_object_new_boolean(result->segments[i].read));
        json_object_object_add(seg, "write", json_object_new_boolean(result->segments[i].write));
        json_object_object_add(seg, "execute", json_object_new_boolean(result->segments[i].execute));
        json_object_array_add(segments, seg);
    }
    json_object_object_add(resp, "segments", segments);

    /* Imports */
    json_object *imports = json_object_new_array();
    for (size_t i = 0; i < result->imports_count; i++) {
        json_object *imp = json_object_new_object();
        json_object_object_add(imp, "name", json_object_new_string(result->imports[i].name ?: ""));
        json_object_object_add(imp, "address", json_object_new_int64(result->imports[i].address));
        json_object_array_add(imports, imp);
    }
    json_object_object_add(resp, "imports", imports);

    /* Call sites */
    json_object *call_sites = json_object_new_array();
    for (size_t i = 0; i < result->call_sites_count; i++) {
        json_object *cs = json_object_new_object();
        json_object_object_add(cs, "target_function", json_object_new_string(result->call_sites[i].target_function ?: ""));
        json_object_object_add(cs, "call_address", json_object_new_int64(result->call_sites[i].call_address));
        json_object_object_add(cs, "caller_function", json_object_new_string(result->call_sites[i].caller_function ?: ""));
        json_object_array_add(call_sites, cs);
    }
    json_object_object_add(resp, "call_sites", call_sites);

    /* Suspicious strings */
    json_object *sus_strings = json_object_new_array();
    for (size_t i = 0; i < result->suspicious_strings_count; i++) {
        json_object *s = json_object_new_object();
        json_object_object_add(s, "address", json_object_new_int64(result->suspicious_strings[i].address));
        json_object_object_add(s, "value", json_object_new_string(result->suspicious_strings[i].value ?: ""));
        json_object_array_add(sus_strings, s);
    }
    json_object_object_add(resp, "suspicious_strings", sus_strings);

    aio_triage_result_free(result);
    send_json_obj(client_fd, 200, resp);
}

/* ============================================================================
 * API: Heap Analysis
 * ==========================================================================*/
static void handle_api_heap(int client_fd, const char *body) {
    json_object *req = json_tokener_parse(body);
    if (!req) { send_error(client_fd, 400, "Invalid JSON"); return; }

    const char *source_type = "pid";
    int pid = 0;
    const char *core_file = NULL;
    const char *vmcore_file = NULL;
    const char *vmlinux_file = NULL;
    const char *allocator_str = "glibc";
    const char *format_str = "summary";
    const char *output_file = NULL;
    int pretty = 0;
    int include_data = 0;
    size_t data_limit = 0;
    const char *cache_name = NULL;
    size_t arena_index = 0;
    const char *bin_str = NULL;

    json_object *val;
    if (json_object_object_get_ex(req, "source", &val)) source_type = json_object_get_string(val);
    if (json_object_object_get_ex(req, "pid", &val)) pid = json_object_get_int(val);
    if (json_object_object_get_ex(req, "core_file", &val)) core_file = json_object_get_string(val);
    if (json_object_object_get_ex(req, "vmcore_file", &val)) vmcore_file = json_object_get_string(val);
    if (json_object_object_get_ex(req, "vmlinux_file", &val)) vmlinux_file = json_object_get_string(val);
    if (json_object_object_get_ex(req, "allocator", &val)) allocator_str = json_object_get_string(val);
    if (json_object_object_get_ex(req, "format", &val)) format_str = json_object_get_string(val);
    if (json_object_object_get_ex(req, "output_file", &val)) output_file = json_object_get_string(val);
    if (json_object_object_get_ex(req, "pretty", &val)) pretty = json_object_get_boolean(val);
    if (json_object_object_get_ex(req, "include_data", &val)) include_data = json_object_get_boolean(val);
    if (json_object_object_get_ex(req, "data_limit", &val)) data_limit = (size_t)json_object_get_int64(val);
    if (json_object_object_get_ex(req, "cache_name", &val)) cache_name = json_object_get_string(val);
    if (json_object_object_get_ex(req, "arena_index", &val)) arena_index = (size_t)json_object_get_int64(val);
    if (json_object_object_get_ex(req, "bin", &val)) bin_str = json_object_get_string(val);

    aio_heap_allocator_t allocator = AIO_HEAP_ALLOC_GLIBC;
    if (strcmp(allocator_str, "jemalloc") == 0) allocator = AIO_HEAP_ALLOC_JEMALLOC;
    else if (strcmp(allocator_str, "slab") == 0) allocator = AIO_HEAP_ALLOC_SLAB;

    aio_heap_format_t format = AIO_HEAP_FMT_SUMMARY;
    if (strcmp(format_str, "json") == 0) format = AIO_HEAP_FMT_JSON;
    else if (strcmp(format_str, "graphml") == 0) format = AIO_HEAP_FMT_GRAPHML;
    else if (strcmp(format_str, "raw") == 0) format = AIO_HEAP_FMT_RAW;

    aio_heap_ctx_t *ctx = NULL;
    if (strcmp(source_type, "pid") == 0) {
        if (pid <= 0) { json_object_put(req); send_error(client_fd, 400, "pid required"); return; }
        ctx = aio_heap_open_pid(pid, allocator);
    } else if (strcmp(source_type, "core") == 0) {
        if (!core_file) { json_object_put(req); send_error(client_fd, 400, "core_file required"); return; }
        ctx = aio_heap_open_core(core_file, allocator);
    } else if (strcmp(source_type, "vmcore") == 0) {
        if (!vmcore_file) { json_object_put(req); send_error(client_fd, 400, "vmcore_file required"); return; }
        ctx = aio_heap_open_vmcore(vmcore_file, vmlinux_file);
    } else {
        json_object_put(req);
        send_error(client_fd, 400, "Invalid source type");
        return;
    }

    if (!ctx) {
        json_object_put(req);
        send_error(client_fd, 500, "Failed to open heap context");
        return;
    }

    aio_heap_output_opts_t opts = aio_heap_default_output_opts;
    opts.format = format;
    opts.pretty = pretty;
    opts.include_data = include_data;
    opts.data_limit = data_limit;
    if (output_file) {
        opts.out = fopen(output_file, "w");
        if (!opts.out) {
            aio_heap_close(ctx);
            json_object_put(req);
            send_error(client_fd, 500, "Cannot open output file");
            return;
        }
    } else {
        /* Capture output to string */
        opts.out = open_memstream((char **)&output_file, (size_t *)&data_limit);
    }

    json_object *resp = json_object_new_object();
    json_object_object_add(resp, "status", json_object_new_string("ok"));

    /* Collect stats */
    aio_heap_stats_t *stats = aio_heap_stats_new();
    if (aio_heap_collect_stats(ctx, stats) == 0) {
        json_object *stats_obj = json_object_new_object();
        json_object_object_add(stats_obj, "total_arenas", json_object_new_int64(aio_heap_stats_total_arenas(stats)));
        json_object_object_add(stats_obj, "total_chunks", json_object_new_int64(aio_heap_stats_total_chunks(stats)));
        json_object_object_add(stats_obj, "free_chunks", json_object_new_int64(aio_heap_stats_free_chunks(stats)));
        json_object_object_add(stats_obj, "total_bytes", json_object_new_int64(aio_heap_stats_total_bytes(stats)));
        json_object_object_add(stats_obj, "free_bytes", json_object_new_int64(aio_heap_stats_free_bytes(stats)));
        json_object_object_add(stats_obj, "largest_free", json_object_new_int64(aio_heap_stats_largest_free(stats)));
        json_object_object_add(stats_obj, "mmap_regions", json_object_new_int64(aio_heap_stats_mmap_regions(stats)));
        json_object_object_add(stats_obj, "mmap_bytes", json_object_new_int64(aio_heap_stats_mmap_bytes(stats)));
        json_object_object_add(resp, "stats", stats_obj);
    }
    aio_heap_stats_free(stats);

    /* Dump specific arena/cache/bin if requested */
    if (allocator == AIO_HEAP_ALLOC_GLIBC) {
        if (bin_str) {
            /* Parse bin type,index */
            char *copy = strdup(bin_str);
            char *comma = strchr(copy, ',');
            if (comma) {
                *comma = '\0';
                aio_heap_glibc_bin_type_t bin_type = AIO_HEAP_GLIBC_BIN_UNSORTED;
                if (strcmp(copy, "fast") == 0) bin_type = AIO_HEAP_GLIBC_BIN_FAST;
                else if (strcmp(copy, "unsorted") == 0) bin_type = AIO_HEAP_GLIBC_BIN_UNSORTED;
                else if (strcmp(copy, "small") == 0) bin_type = AIO_HEAP_GLIBC_BIN_SMALL;
                else if (strcmp(copy, "large") == 0) bin_type = AIO_HEAP_GLIBC_BIN_LARGE;
                size_t bin_index = strtoull(comma + 1, NULL, 10);

                aio_heap_arena_t *arena = (arena_index == 0) ? aio_heap_glibc_main_arena(ctx) : aio_heap_glibc_thread_arena(ctx, arena_index);
                if (arena) {
                    aio_heap_bin_t *bin = aio_heap_glibc_get_bin(arena, bin_type, bin_index);
                    if (bin) {
                        json_object *chunks = json_object_new_array();
                        aio_heap_glibc_iterate_bin(bin, heap_bin_chunk_cb, chunks);
                        json_object_object_add(resp, "bin_chunks", chunks);
                    }
                }
            }
            free(copy);
        } else if (arena_index > 0) {
            aio_heap_arena_t *arena = aio_heap_glibc_thread_arena(ctx, arena_index);
            if (arena) {
                aio_heap_dump_arena(arena, &opts);
            }
        } else {
            size_t n = aio_heap_glibc_arena_count(ctx);
            json_object *arenas = json_object_new_array();
            for (size_t i = 0; i < n; i++) {
                aio_heap_arena_t *arena = (i == 0) ? aio_heap_glibc_main_arena(ctx) : aio_heap_glibc_thread_arena(ctx, i);
                if (arena) {
                    json_object *a = json_object_new_object();
                    json_object_object_add(a, "index", json_object_new_int64(i));
                    json_object_object_add(a, "address", json_object_new_int64(0)); /* would need arena addr accessor */
                    json_object_array_add(arenas, a);
                }
            }
            json_object_object_add(resp, "arenas", arenas);
        }
    } else if (allocator == AIO_HEAP_ALLOC_JEMALLOC) {
        size_t n = aio_heap_jemalloc_arena_count(ctx);
        json_object *arenas = json_object_new_array();
        for (size_t i = 0; i < n; i++) {
            aio_heap_arena_t *arena = aio_heap_jemalloc_arena(ctx, i);
            if (arena) {
                json_object *a = json_object_new_object();
                json_object_object_add(a, "index", json_object_new_int64(i));
                json_object_object_add(a, "address", json_object_new_int64(aio_heap_jemalloc_arena_addr(arena)));
                json_object_array_add(arenas, a);
            }
        }
        json_object_object_add(resp, "arenas", arenas);
    } else if (allocator == AIO_HEAP_ALLOC_SLAB) {
        if (cache_name) {
            aio_heap_cache_t *cache = aio_heap_slab_find_cache(ctx, cache_name);
            if (cache) {
                aio_heap_dump_cache(cache, &opts);
            }
        } else {
            json_object *caches = json_object_new_array();
            aio_heap_slab_iterate_caches(ctx, heap_slab_cache_cb, caches);
            json_object_object_add(resp, "caches", caches);
        }
    }

    if (opts.out && opts.out != stdout) {
        fflush(opts.out);
        if (opts.out != stdout && opts.out != stderr) {
            /* If we used open_memstream, get the buffer */
            char *buf = NULL;
            size_t len = 0;
            fseek(opts.out, 0, SEEK_END);
            len = ftell(opts.out);
            fseek(opts.out, 0, SEEK_SET);
            buf = malloc(len + 1);
            fread(buf, 1, len, opts.out);
            buf[len] = '\0';
            json_object_object_add(resp, "output", json_object_new_string(buf));
            free(buf);
        }
        fclose(opts.out);
    }

    aio_heap_close(ctx);
    json_object_put(req);
    send_json_obj(client_fd, 200, resp);
}

/* ============================================================================
 * API: Shellcode
 * ==========================================================================*/
static void handle_api_shellcode(int client_fd, const char *body) {
    json_object *req = json_tokener_parse(body);
    if (!req) { send_error(client_fd, 400, "Invalid JSON"); return; }

    const char *action = "generate";
    json_object *val;
    if (json_object_object_get_ex(req, "action", &val)) action = json_object_get_string(val);

    json_object *resp = json_object_new_object();

    if (strcmp(action, "generate") == 0) {
        const char *template_str = "execve";
        const char *arch_str = "x86_64";
        uint16_t port = 4444;
        const char *ip = NULL;
        const char *cmd = "/bin/sh";
        const char *output = NULL;

        if (json_object_object_get_ex(req, "template", &val)) template_str = json_object_get_string(val);
        if (json_object_object_get_ex(req, "arch", &val)) arch_str = json_object_get_string(val);
        if (json_object_object_get_ex(req, "port", &val)) port = (uint16_t)json_object_get_int(val);
        if (json_object_object_get_ex(req, "ip", &val)) ip = json_object_get_string(val);
        if (json_object_object_get_ex(req, "cmd", &val)) cmd = json_object_get_string(val);
        if (json_object_object_get_ex(req, "output", &val)) output = json_object_get_string(val);

        aio_arch_t arch = (strcmp(arch_str, "aarch64") == 0) ? AIO_ARCH_AARCH64 : AIO_ARCH_X86_64;
        aio_sc_template_t tmpl = AIO_SC_TEMPLATE_EXECVE;
        if (strcmp(template_str, "bind") == 0) tmpl = AIO_SC_TEMPLATE_BIND;
        else if (strcmp(template_str, "reverse") == 0) tmpl = AIO_SC_TEMPLATE_REVERSE;

        aio_sc_template_config_t cfg = {
            .arch = arch, .type = tmpl, .port = port, .ip = ip, .cmd = cmd
        };

        size_t len = 0;
        aio_error_t err = aio_sc_template_generate(&cfg, NULL, &len);
        if (err != AIO_OK) {
            json_object_object_add(resp, "status", json_object_new_string("error"));
            json_object_object_add(resp, "message", json_object_new_string(aio_strerror(err)));
            send_json_obj(client_fd, 500, resp);
            json_object_put(req);
            return;
        }

        uint8_t *data = malloc(len);
        err = aio_sc_template_generate(&cfg, data, &len);
        if (err != AIO_OK) {
            free(data);
            json_object_object_add(resp, "status", json_object_new_string("error"));
            json_object_object_add(resp, "message", json_object_new_string(aio_strerror(err)));
            send_json_obj(client_fd, 500, resp);
            json_object_put(req);
            return;
        }

        if (output) {
            FILE *f = fopen(output, "wb");
            if (f) { fwrite(data, 1, len, f); fclose(f); }
        }

        /* Encode as base64 for JSON transport */
        json_object_object_add(resp, "status", json_object_new_string("ok"));
        json_object_object_add(resp, "length", json_object_new_int64(len));
        json_object_object_add(resp, "output_file", json_object_new_string(output ?: ""));

        json_object_put(req);
        free(data);
        send_json_obj(client_fd, 200, resp);
        return;
    }

    if (strcmp(action, "encode") == 0 || strcmp(action, "decode") == 0 || strcmp(action, "polymorphic") == 0) {
        const char *input_file = NULL;
        const char *output_file = NULL;
        const char *encoder_str = "xor";
        uint8_t key = 0;
        const char *bad_bytes_str = "00,0a,0d";

        if (json_object_object_get_ex(req, "input_file", &val)) input_file = json_object_get_string(val);
        if (json_object_object_get_ex(req, "output_file", &val)) output_file = json_object_get_string(val);
        if (json_object_object_get_ex(req, "encoder", &val)) encoder_str = json_object_get_string(val);
        if (json_object_object_get_ex(req, "key", &val)) key = (uint8_t)strtoul(json_object_get_string(val), NULL, 0);
        if (json_object_object_get_ex(req, "bad_bytes", &val)) bad_bytes_str = json_object_get_string(val);

        if (!input_file) {
            json_object_put(req);
            send_error(client_fd, 400, "input_file required");
            return;
        }

        /* Read input file */
        FILE *f = fopen(input_file, "rb");
        if (!f) {
            json_object_put(req);
            send_error(client_fd, 400, "Cannot open input file");
            return;
        }
        fseek(f, 0, SEEK_END);
        size_t len = ftell(f);
        fseek(f, 0, SEEK_SET);
        uint8_t *data = malloc(len);
        fread(data, 1, len, f);
        fclose(f);

        /* Parse bad bytes */
        uint8_t bad_bytes[256];
        size_t bad_bytes_len = 0;
        char *copy = strdup(bad_bytes_str);
        char *token = strtok(copy, ",");
        while (token && bad_bytes_len < 256) {
            bad_bytes[bad_bytes_len++] = (uint8_t)strtoul(token, NULL, 16);
            token = strtok(NULL, ",");
        }
        free(copy);

        aio_sc_encoder_type_t enc_type = AIO_SC_ENC_XOR;
        if (strcmp(encoder_str, "add") == 0) enc_type = AIO_SC_ENC_ADD;
        else if (strcmp(encoder_str, "rol") == 0) enc_type = AIO_SC_ENC_ROL;
        else if (strcmp(encoder_str, "ror") == 0) enc_type = AIO_SC_ENC_ROR;
        else if (strcmp(encoder_str, "poly") == 0) enc_type = AIO_SC_ENC_POLY;

        aio_error_t err = AIO_OK;
        uint8_t found_key = key;

        if (strcmp(action, "encode") == 0) {
            if (key == 0) {
                err = aio_sc_find_key(data, len, enc_type, bad_bytes, bad_bytes_len, &found_key);
                if (err != AIO_OK) {
                    free(data);
                    json_object_put(req);
                    send_error(client_fd, 400, "No valid key found for bad bytes");
                    return;
                }
            }
            aio_sc_encoder_ctx_t ctx = { .data = data, .len = len, .key = found_key, .type = enc_type,
                                          .bad_bytes = bad_bytes, .bad_bytes_len = bad_bytes_len };
            err = aio_sc_encode(&ctx);
        } else if (strcmp(action, "decode") == 0) {
            aio_sc_encoder_ctx_t ctx = { .data = data, .len = len, .key = key, .type = enc_type };
            err = aio_sc_decode(&ctx);
        } else if (strcmp(action, "polymorphic") == 0) {
            uint8_t *out_data = malloc(len);
            size_t out_len = len;
            err = aio_sc_polymorphic(data, len, bad_bytes, bad_bytes_len, out_data, &out_len);
            if (err == AIO_OK) {
                free(data);
                data = out_data;
                len = out_len;
            }
        }

        if (err != AIO_OK) {
            free(data);
            json_object_put(req);
            json_object_object_add(resp, "status", json_object_new_string("error"));
            json_object_object_add(resp, "message", json_object_new_string(aio_strerror(err)));
            send_json_obj(client_fd, 500, resp);
            return;
        }

        if (output_file) {
            FILE *out = fopen(output_file, "wb");
            if (out) { fwrite(data, 1, len, out); fclose(out); }
        }

        json_object_object_add(resp, "status", json_object_new_string("ok"));
        json_object_object_add(resp, "length", json_object_new_int64(len));
        json_object_object_add(resp, "key", json_object_new_int64(found_key));
        json_object_object_add(resp, "output_file", json_object_new_string(output_file ?: ""));

        json_object_put(req);
        free(data);
        send_json_obj(client_fd, 200, resp);
        return;
    }

    if (strcmp(action, "find_key") == 0) {
        const char *input_file = NULL;
        const char *encoder_str = "xor";
        const char *bad_bytes_str = "00,0a,0d";

        if (json_object_object_get_ex(req, "input_file", &val)) input_file = json_object_get_string(val);
        if (json_object_object_get_ex(req, "encoder", &val)) encoder_str = json_object_get_string(val);
        if (json_object_object_get_ex(req, "bad_bytes", &val)) bad_bytes_str = json_object_get_string(val);

        if (!input_file) {
            json_object_put(req);
            send_error(client_fd, 400, "input_file required");
            return;
        }

        FILE *f = fopen(input_file, "rb");
        if (!f) { json_object_put(req); send_error(client_fd, 400, "Cannot open input file"); return; }
        fseek(f, 0, SEEK_END);
        size_t len = ftell(f);
        fseek(f, 0, SEEK_SET);
        uint8_t *data = malloc(len);
        fread(data, 1, len, f);
        fclose(f);

        uint8_t bad_bytes[256];
        size_t bad_bytes_len = 0;
        char *copy = strdup(bad_bytes_str);
        char *token = strtok(copy, ",");
        while (token && bad_bytes_len < 256) {
            bad_bytes[bad_bytes_len++] = (uint8_t)strtoul(token, NULL, 16);
            token = strtok(NULL, ",");
        }
        free(copy);

        aio_sc_encoder_type_t enc_type = AIO_SC_ENC_XOR;
        if (strcmp(encoder_str, "add") == 0) enc_type = AIO_SC_ENC_ADD;
        else if (strcmp(encoder_str, "rol") == 0) enc_type = AIO_SC_ENC_ROL;
        else if (strcmp(encoder_str, "ror") == 0) enc_type = AIO_SC_ENC_ROR;
        else if (strcmp(encoder_str, "poly") == 0) enc_type = AIO_SC_ENC_POLY;

        uint8_t key = 0;
        aio_error_t err = aio_sc_find_key(data, len, enc_type, bad_bytes, bad_bytes_len, &key);
        free(data);

        if (err != AIO_OK) {
            json_object_put(req);
            json_object_object_add(resp, "status", json_object_new_string("error"));
            json_object_object_add(resp, "message", json_object_new_string("No valid key found"));
            send_json_obj(client_fd, 400, resp);
            return;
        }

        json_object_object_add(resp, "status", json_object_new_string("ok"));
        char key_str[8];
        snprintf(key_str, sizeof(key_str), "0x%02x", key);
        json_object_object_add(resp, "key", json_object_new_string(key_str));
        json_object_object_add(resp, "key_decimal", json_object_new_int(key));
        json_object_put(req);
        send_json_obj(client_fd, 200, resp);
        return;
    }

    if (strcmp(action, "decoder_stub") == 0) {
        const char *arch_str = "x86_64";
        const char *encoder_str = "xor";
        uint8_t key = 0;
        const char *output = NULL;

        if (json_object_object_get_ex(req, "arch", &val)) arch_str = json_object_get_string(val);
        if (json_object_object_get_ex(req, "encoder", &val)) encoder_str = json_object_get_string(val);
        if (json_object_object_get_ex(req, "key", &val)) key = (uint8_t)strtoul(json_object_get_string(val), NULL, 0);
        if (json_object_object_get_ex(req, "output", &val)) output = json_object_get_string(val);

        aio_arch_t arch = (strcmp(arch_str, "aarch64") == 0) ? AIO_ARCH_AARCH64 : AIO_ARCH_X86_64;
        aio_sc_encoder_type_t enc_type = AIO_SC_ENC_XOR;
        if (strcmp(encoder_str, "add") == 0) enc_type = AIO_SC_ENC_ADD;
        else if (strcmp(encoder_str, "rol") == 0) enc_type = AIO_SC_ENC_ROL;
        else if (strcmp(encoder_str, "ror") == 0) enc_type = AIO_SC_ENC_ROR;

        size_t len = 0;
        aio_error_t err = aio_sc_decoder_stub(arch, enc_type, key, NULL, &len);
        if (err != AIO_OK) {
            json_object_put(req);
            json_object_object_add(resp, "status", json_object_new_string("error"));
            json_object_object_add(resp, "message", json_object_new_string(aio_strerror(err)));
            send_json_obj(client_fd, 500, resp);
            return;
        }

        uint8_t *data = malloc(len);
        err = aio_sc_decoder_stub(arch, enc_type, key, data, &len);
        if (err != AIO_OK) {
            free(data);
            json_object_put(req);
            json_object_object_add(resp, "status", json_object_new_string("error"));
            json_object_object_add(resp, "message", json_object_new_string(aio_strerror(err)));
            send_json_obj(client_fd, 500, resp);
            return;
        }

        if (output) {
            FILE *f = fopen(output, "wb");
            if (f) { fwrite(data, 1, len, f); fclose(f); }
        }

        json_object_object_add(resp, "status", json_object_new_string("ok"));
        json_object_object_add(resp, "length", json_object_new_int64(len));
        json_object_object_add(resp, "output_file", json_object_new_string(output ?: ""));
        json_object_put(req);
        free(data);
        send_json_obj(client_fd, 200, resp);
        return;
    }

    json_object_put(req);
    json_object_object_add(resp, "status", json_object_new_string("error"));
    json_object_object_add(resp, "message", json_object_new_string("Unknown action"));
    send_json_obj(client_fd, 400, resp);
}

/* Heap callback functions */
static int heap_bin_chunk_cb(aio_heap_chunk_t *chunk, void *user) {
    json_object *arr = (json_object *)user;
    json_object *c = json_object_new_object();
    json_object_object_add(c, "address", json_object_new_int64(aio_heap_chunk_addr(chunk)));
    json_object_object_add(c, "size", json_object_new_int64(aio_heap_chunk_size(chunk)));
    json_object_object_add(c, "free", json_object_new_boolean(aio_heap_chunk_is_free(chunk)));
    json_object_object_add(c, "mmap", json_object_new_boolean(aio_heap_chunk_is_mmap(chunk)));
    json_object_array_add(arr, c);
    return 0;
}

static int heap_slab_cache_cb(aio_heap_cache_t *cache, void *user) {
    json_object *arr = (json_object *)user;
    json_object *c = json_object_new_object();
    json_object_object_add(c, "name", json_object_new_string(aio_heap_cache_name(cache)));
    json_object_object_add(c, "object_size", json_object_new_int64(aio_heap_cache_object_size(cache)));
    json_object_object_add(c, "address", json_object_new_int64(aio_heap_cache_addr(cache)));
    json_object_array_add(arr, c);
    return 0;
}

/* ============================================================================
 * API: Version
 * ==========================================================================*/
static void handle_api_version(int client_fd, const char *body) {
    (void)body;
    json_object *resp = json_object_new_object();
    json_object_object_add(resp, "version", json_object_new_string(aio_version_string()));
    json_object_object_add(resp, "api_version", json_object_new_int(aio_version()));
    send_json_obj(client_fd, 200, resp);
}

static void handle_request(int client_fd, char *request, size_t req_len) {
    char method[16], path[256], version[16];
    sscanf(request, "%15s %255s %15s", method, path, version);

    char *body = strstr(request, "\r\n\r\n");
    if (body) body += 4; else body = "";

    struct aio_gui_server *server = NULL; /* would need thread-local or passed via context */

    if (strncmp(path, "/api/", 5) == 0) {
        if (strcmp(path, "/api/version") == 0) handle_api_version(client_fd, body);
        else if (strncmp(path, "/api/elf-stub", 13) == 0) handle_api_elf_stub(client_fd, body);
        else if (strncmp(path, "/api/triage", 11) == 0) handle_api_triage(client_fd, body);
        else if (strncmp(path, "/api/heap", 9) == 0) handle_api_heap(client_fd, body);
        else if (strncmp(path, "/api/shellcode", 14) == 0) handle_api_shellcode(client_fd, body);
        else {
            send_error(client_fd, 404, "API endpoint not found");
        }
    } else {
        handle_static(client_fd, path);
    }
}

static void *client_thread(void *arg) {
    int client_fd = *(int *)arg;
    free(arg);

    char buffer[BUFFER_SIZE];
    ssize_t n = read(client_fd, buffer, BUFFER_SIZE - 1);
    if (n > 0) {
        buffer[n] = '\0';
        handle_request(client_fd, buffer, n);
    }
    close(client_fd);
    return NULL;
}

static void *server_thread(void *arg) {
    struct aio_gui_server *server = arg;
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(server->port);
    inet_pton(AF_INET, server->bind_addr, &addr.sin_addr);

    server->server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server->server_fd < 0) return NULL;

    int opt = 1;
    setsockopt(server->server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    if (bind(server->server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(server->server_fd);
        return NULL;
    }

    if (listen(server->server_fd, MAX_CLIENTS) < 0) {
        close(server->server_fd);
        return NULL;
    }

    printf("AIO GUI running at http://%s:%d\n", server->bind_addr, server->port);
    if (server->config.open_browser) {
        char cmd[128];
        snprintf(cmd, sizeof(cmd), "xdg-open http://%s:%d 2>/dev/null || open http://%s:%d 2>/dev/null || start http://%s:%d",
                 server->bind_addr, server->port, server->bind_addr, server->port, server->bind_addr, server->port);
        system(cmd);
    }

    server->running = 1;
    while (server->running) {
        struct sockaddr_in client_addr;
        socklen_t client_len = sizeof(client_addr);
        int client_fd = accept(server->server_fd, (struct sockaddr *)&client_addr, &client_len);
        if (client_fd < 0) {
            if (!server->running) break;
            continue;
        }

        int *client_fd_ptr = malloc(sizeof(int));
        *client_fd_ptr = client_fd;
        pthread_t tid;
        pthread_create(&tid, NULL, client_thread, client_fd_ptr);
        pthread_detach(tid);
    }

    close(server->server_fd);
    return NULL;
}

aio_error_t aio_gui_start(const aio_gui_config_t *config, aio_gui_server_t **out_server) {
    if (!config || !out_server) return AIO_ERR_INVAL;

    struct aio_gui_server *server = calloc(1, sizeof(struct aio_gui_server));
    if (!server) return AIO_ERR_NOMEM;

    server->config = *config;
    server->port = config->port > 0 ? config->port : 8080;
    strncpy(server->bind_addr, config->bind_addr ? config->bind_addr : "127.0.0.1", sizeof(server->bind_addr) - 1);

    if (pthread_create(&server->thread, NULL, server_thread, server) != 0) {
        free(server);
        return AIO_ERR_BACKEND;
    }

    usleep(100000);  // Wait for server to start
    *out_server = server;
    return AIO_OK;
}

void aio_gui_stop(aio_gui_server_t *server) {
    if (!server) return;
    server->running = 0;
    if (server->server_fd >= 0) {
        shutdown(server->server_fd, SHUT_RDWR);
    }
    pthread_join(server->thread, NULL);
    free(server);
}

aio_error_t aio_gui_run(const aio_gui_config_t *config) {
    aio_gui_server_t *server;
    aio_error_t err = aio_gui_start(config, &server);
    if (err != AIO_OK) return err;

    signal(SIGINT, SIG_IGN);
    signal(SIGTERM, SIG_IGN);

    printf("Press Ctrl+C to stop...\n");
    while (server->running) {
        sleep(1);
    }

    aio_gui_stop(server);
    return AIO_OK;
}