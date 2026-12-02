#include <pybind11/pybind11.h>
#include <pybind11/stl.h>
#include <aio/heap.h>

namespace py = pybind11;

PYBIND11_MODULE(aio_heap_viz, m) {
    m.doc() = "AIO Heap Visualization bindings";

    py::enum_<aio_heap_allocator_t>(m, "Allocator")
        .value("GLIBC", AIO_HEAP_ALLOC_GLIBC)
        .value("JEMALLOC", AIO_HEAP_ALLOC_JEMALLOC)
        .value("SLAB", AIO_HEAP_ALLOC_SLAB)
        .export_values();

    py::enum_<aio_heap_backend_t>(m, "Backend")
        .value("PTRACE", AIO_HEAP_BACKEND_PTRACE)
        .value("CORE", AIO_HEAP_BACKEND_CORE)
        .value("VMCORE", AIO_HEAP_BACKEND_VMCORE)
        .export_values();

    py::enum_<aio_heap_format_t>(m, "Format")
        .value("JSON", AIO_HEAP_FMT_JSON)
        .value("GRAPHML", AIO_HEAP_FMT_GRAPHML)
        .value("SUMMARY", AIO_HEAP_FMT_SUMMARY)
        .value("RAW", AIO_HEAP_FMT_RAW)
        .export_values();

    py::enum_<aio_heap_glibc_bin_type_t>(m, "GlibcBinType")
        .value("FAST", AIO_HEAP_GLIBC_BIN_FAST)
        .value("UNSORTED", AIO_HEAP_GLIBC_BIN_UNSORTED)
        .value("SMALL", AIO_HEAP_GLIBC_BIN_SMALL)
        .value("LARGE", AIO_HEAP_GLIBC_BIN_LARGE)
        .value("TCACHE", AIO_HEAP_GLIBC_BIN_TCACHE)
        .export_values();

    // Opaque handles
    py::class_<aio_heap_ctx_t, std::unique_ptr<aio_heap_ctx_t, py::capsule>>(m, "Context")
        .def(py::init<>())
        .def("__bool__", [](const aio_heap_ctx_t *c) { return c != nullptr; });

    py::class_<aio_heap_arena_t>(m, "Arena")
        .def_readonly("data", &aio_heap_arena_t::data)
        .def_readonly("size", &aio_heap_arena_t::size)
        .def_readonly("addr", &aio_heap_arena_t::addr);

    py::class_<aio_heap_chunk_t>(m, "Chunk")
        .def_readonly("data", &aio_heap_chunk_t::data)
        .def_readonly("size", &aio_heap_chunk_t::size)
        .def_readonly("addr", &aio_heap_chunk_t::addr)
        .def_readonly("free", &aio_heap_chunk_t::free)
        .def_readonly("mmap", &aio_heap_chunk_t::mmap)
        .def_readonly("is_arena", &aio_heap_chunk_t::is_arena)
        .def_readonly("fd", &aio_heap_chunk_t::fd)
        .def_readonly("bk", &aio_heap_chunk_t::bk);

    py::class_<aio_heap_bin_t>(m, "Bin")
        .def_readonly("data", &aio_heap_bin_t::data);

    py::class_<aio_heap_cache_t>(m, "Cache")
        .def_readonly("data", &aio_heap_cache_t::data)
        .def_readonly("name", &aio_heap_cache_t::name)
        .def_readonly("obj_size", &aio_heap_cache_t::obj_size);

    py::class_<aio_heap_stats_t>(m, "Stats")
        .def(py::init<>())
        .def_readonly("total_arenas", &aio_heap_stats_t::total_arenas)
        .def_readonly("total_chunks", &aio_heap_stats_t::total_chunks)
        .def_readonly("free_chunks", &aio_heap_stats_t::free_chunks)
        .def_readonly("total_bytes", &aio_heap_stats_t::total_bytes)
        .def_readonly("free_bytes", &aio_heap_stats_t::free_bytes)
        .def_readonly("largest_free", &aio_heap_stats_t::largest_free)
        .def_readonly("mmap_regions", &aio_heap_stats_t::mmap_regions)
        .def_readonly("mmap_bytes", &aio_heap_stats_t::mmap_bytes);

    py::class_<aio_heap_output_opts_t>(m, "OutputOpts")
        .def(py::init<>())
        .def_readwrite("format", &aio_heap_output_opts_t::format)
        .def_readwrite("pretty", &aio_heap_output_opts_t::pretty)
        .def_readwrite("include_metadata", &aio_heap_output_opts_t::include_metadata)
        .def_readwrite("include_data", &aio_heap_output_opts_t::include_data)
        .def_readwrite("data_limit", &aio_heap_output_opts_t::data_limit);

    // Context management
    m.def("open_pid", [](int pid, aio_heap_allocator_t allocator) {
        aio_heap_ctx_t *ctx = aio_heap_open_pid(pid, allocator);
        if (!ctx) throw py::runtime_error(aio_strerror(aio_last_error()));
        return std::unique_ptr<aio_heap_ctx_t, py::capsule>(ctx, [](aio_heap_ctx_t *p) { aio_heap_close(p); });
    }, "Open heap from live PID", py::arg("pid"), py::arg("allocator"));

    m.def("open_core", [](const std::string &path, aio_heap_allocator_t allocator) {
        aio_heap_ctx_t *ctx = aio_heap_open_core(path.c_str(), allocator);
        if (!ctx) throw py::runtime_error(aio_strerror(aio_last_error()));
        return std::unique_ptr<aio_heap_ctx_t, py::capsule>(ctx, [](aio_heap_ctx_t *p) { aio_heap_close(p); });
    }, "Open heap from ELF coredump", py::arg("path"), py::arg("allocator"));

    m.def("open_vmcore", [](const std::string &path, const std::string &vmlinux) {
        aio_heap_ctx_t *ctx = aio_heap_open_vmcore(path.c_str(), vmlinux.empty() ? nullptr : vmlinux.c_str());
        if (!ctx) throw py::runtime_error(aio_strerror(aio_last_error()));
        return std::unique_ptr<aio_heap_ctx_t, py::capsule>(ctx, [](aio_heap_ctx_t *p) { aio_heap_close(p); });
    }, "Open heap from kernel vmcore", py::arg("path"), py::arg("vmlinux") = "");

    m.def("close", [](aio_heap_ctx_t *ctx) { aio_heap_close(ctx); }, "Close heap context");

    // GLIBC
    m.def("glibc_main_arena", [](aio_heap_ctx_t *ctx) {
        return aio_heap_glibc_main_arena(ctx);
    }, "Get main arena");

    m.def("glibc_thread_arena", [](aio_heap_ctx_t *ctx, size_t index) {
        return aio_heap_glibc_thread_arena(ctx, index);
    }, "Get thread arena");

    m.def("glibc_arena_count", [](aio_heap_ctx_t *ctx) {
        return aio_heap_glibc_arena_count(ctx);
    }, "Get arena count");

    m.def("glibc_get_bin", [](aio_heap_arena_t *arena, aio_heap_glibc_bin_type_t type, size_t idx) {
        return aio_heap_glibc_get_bin(arena, type, idx);
    }, "Get bin");

    // Chunk accessors
    m.def("chunk_addr", &aio_heap_chunk_addr, "Get chunk address");
    m.def("chunk_size", &aio_heap_chunk_size, "Get chunk size");
    m.def("chunk_is_free", &aio_heap_chunk_is_free, "Check if chunk is free");
    m.def("chunk_is_mmap", &aio_heap_chunk_is_mmap, "Check if chunk is mmap");
    m.def("chunk_is_arena", &aio_heap_chunk_is_arena, "Check if chunk is arena");
    m.def("chunk_fd", &aio_heap_chunk_fd, "Get chunk fd");
    m.def("chunk_bk", &aio_heap_chunk_bk, "Get chunk bk");

    // jemalloc
    m.def("jemalloc_arena_count", &aio_heap_jemalloc_arena_count);
    m.def("jemalloc_arena", [](aio_heap_ctx_t *ctx, size_t index) {
        return aio_heap_jemalloc_arena(ctx, index);
    });
    m.def("jemalloc_arena_addr", &aio_heap_jemalloc_arena_addr);
    m.def("jemalloc_arena_nbins", &aio_heap_jemalloc_arena_nbins);
    m.def("jemalloc_bin", [](aio_heap_arena_t *arena, size_t bin_index) {
        return aio_heap_jemalloc_bin(arena, bin_index);
    });

    // Slab
    m.def("slab_find_cache", [](aio_heap_ctx_t *ctx, const std::string &name) {
        return aio_heap_slab_find_cache(ctx, name.c_str());
    });
    m.def("cache_name", &aio_heap_cache_name);
    m.def("cache_object_size", &aio_heap_cache_object_size);
    m.def("cache_addr", &aio_heap_cache_addr);

    // Stats
    m.def("stats_new", []() { return aio_heap_stats_new(); });
    m.def("collect_stats", [](aio_heap_ctx_t *ctx, aio_heap_stats_t *stats) {
        return aio_heap_collect_stats(ctx, stats);
    });
    m.def("stats_total_arenas", &aio_heap_stats_total_arenas);
    m.def("stats_total_chunks", &aio_heap_stats_total_chunks);
    m.def("stats_free_chunks", &aio_heap_stats_free_chunks);
    m.def("stats_total_bytes", &aio_heap_stats_total_bytes);
    m.def("stats_free_bytes", &aio_heap_stats_free_bytes);
    m.def("stats_largest_free", &aio_heap_stats_largest_free);
    m.def("stats_mmap_regions", &aio_heap_stats_mmap_regions);
    m.def("stats_mmap_bytes", &aio_heap_stats_mmap_bytes);

    // Output
    m.def("dump_stats", [](aio_heap_stats_t *stats, const aio_heap_output_opts_t *opts) {
        return aio_heap_dump_stats(stats, opts);
    });
}