#include <pybind11/pybind11.h>
#include <pybind11/stl.h>
#include <aio/aio.h>

namespace py = pybind11;

PYBIND11_MODULE(aio_core, m) {
    m.doc() = "AIO Framework - Core bindings";

    // Version
    m.attr("VERSION_MAJOR") = AIO_VERSION_MAJOR;
    m.attr("VERSION_MINOR") = AIO_VERSION_MINOR;
    m.attr("VERSION_PATCH") = AIO_VERSION_PATCH;
    m.attr("VERSION_STRING") = AIO_VERSION_STRING;

    m.def("version", &aio_version, "Get version as integer");
    m.def("version_string", &aio_version_string, "Get version string");

    // Error codes
    py::enum_<aio_error_t>(m, "Error")
        .value("OK", AIO_OK)
        .value("NOMEM", AIO_ERR_NOMEM)
        .value("INVAL", AIO_ERR_INVAL)
        .value("PERM", AIO_ERR_PERM)
        .value("NOSYM", AIO_ERR_NOSYM)
        .value("PARSE", AIO_ERR_PARSE)
        .value("VERSION", AIO_ERR_VERSION)
        .value("BACKEND", AIO_ERR_BACKEND)
        .value("NOTFOUND", AIO_ERR_NOTFOUND)
        .value("EXEC", AIO_ERR_EXEC)
        .value("UNSUPPORTED", AIO_ERR_UNSUPPORTED)
        .export_values();

    m.def("strerror", &aio_strerror, "Get error string");
    m.def("last_error", &aio_last_error, "Get last error (thread-local)");

    // Architecture
    py::enum_<aio_arch_t>(m, "Arch")
        .value("UNKNOWN", AIO_ARCH_UNKNOWN)
        .value("X86_64", AIO_ARCH_X86_64)
        .value("AARCH64", AIO_ARCH_AARCH64)
        .value("ARM", AIO_ARCH_ARM)
        .value("RISCV64", AIO_ARCH_RISCV64)
        .export_values();

    m.def("arch_from_string", &aio_arch_from_string, "Parse architecture string");
    m.def("arch_to_string", &aio_arch_to_string, "Architecture to string");
    m.def("arch_ptr_size", &aio_arch_ptr_size, "Pointer size for architecture");

    // Memory backend types
    py::enum_<aio_mem_backend_type_t>(m, "MemBackend")
        .value("PTRACE", AIO_MEM_BACKEND_PTRACE)
        .value("FILE", AIO_MEM_BACKEND_FILE)
        .value("CORE", AIO_MEM_BACKEND_CORE)
        .value("VMCORE", AIO_MEM_BACKEND_VMCORE)
        .export_values();

    // Memory backend (opaque handle)
    py::class_<aio_mem_backend_t, std::unique_ptr<aio_mem_backend_t, py::capsule>>(m, "MemBackend")
        .def(py::init<>())
        .def("__bool__", [](const aio_mem_backend_t *b) { return b != nullptr; });

    m.def("mem_open", [](aio_mem_backend_type_t type, const std::string &path, int pid) {
        aio_mem_backend_t *b = aio_mem_open(type, path.empty() ? nullptr : path.c_str(), pid);
        if (!b) throw py::value_error(aio_strerror(aio_last_error()));
        return std::unique_ptr<aio_mem_backend_t, py::capsule>(b, [](aio_mem_backend_t *p) { aio_mem_close(p); });
    }, "Open memory backend", py::arg("type"), py::arg("path") = "", py::arg("pid") = 0);

    m.def("mem_read", [](aio_mem_backend_t *b, uint64_t addr, size_t len) {
        py::bytes buf(len, '\0');
        ssize_t n = aio_mem_read(b, addr, PyBytes_AsString(buf.ptr()), len);
        if (n < 0) throw py::runtime_error("mem_read failed");
        return py::bytes(PyBytes_AsString(buf.ptr()), n);
    }, "Read memory", py::arg("backend"), py::arg("addr"), py::arg("len"));

    m.def("mem_type", &aio_mem_type, "Get backend type");

    // ELF64 parsing
    py::class_<aio_elf64_ehdr_t>(m, "ELF64Ehdr")
        .def_readwrite("type", &aio_elf64_ehdr_t::type)
        .def_readwrite("machine", &aio_elf64_ehdr_t::machine)
        .def_readwrite("version", &aio_elf64_ehdr_t::version)
        .def_readwrite("entry", &aio_elf64_ehdr_t::entry)
        .def_readwrite("phoff", &aio_elf64_ehdr_t::phoff)
        .def_readwrite("shoff", &aio_elf64_ehdr_t::shoff)
        .def_readwrite("flags", &aio_elf64_ehdr_t::flags)
        .def_readwrite("ehsize", &aio_elf64_ehdr_t::ehsize)
        .def_readwrite("phentsize", &aio_elf64_ehdr_t::phentsize)
        .def_readwrite("phnum", &aio_elf64_ehdr_t::phnum)
        .def_readwrite("shentsize", &aio_elf64_ehdr_t::shentsize)
        .def_readwrite("shnum", &aio_elf64_ehdr_t::shnum)
        .def_readwrite("shstrndx", &aio_elf64_ehdr_t::shstrndx);

    py::class_<aio_elf64_phdr_t>(m, "ELF64Phdr")
        .def_readwrite("type", &aio_elf64_phdr_t::type)
        .def_readwrite("flags", &aio_elf64_phdr_t::flags)
        .def_readwrite("offset", &aio_elf64_phdr_t::offset)
        .def_readwrite("vaddr", &aio_elf64_phdr_t::vaddr)
        .def_readwrite("paddr", &aio_elf64_phdr_t::paddr)
        .def_readwrite("filesz", &aio_elf64_phdr_t::filesz)
        .def_readwrite("memsz", &aio_elf64_phdr_t::memsz)
        .def_readwrite("align", &aio_elf64_phdr_t::align);

    m.def("elf64_parse", [](aio_mem_backend_t *b, uint64_t base) {
        aio_elf64_ehdr_t ehdr;
        aio_elf64_phdr_t *phdrs = nullptr;
        size_t phnum = 0;
        int r = aio_elf64_parse(b, base, &ehdr, &phdrs, &phnum);
        if (r < 0) throw py::runtime_error("elf64_parse failed");

        py::list segs;
        for (size_t i = 0; i < phnum; i++) {
            segs.append(py::cast(phdrs[i]));
        }
        free(phdrs);
        return py::make_tuple(py::cast(ehdr), segs);
    }, "Parse ELF64", py::arg("backend"), py::arg("base") = 0);

    m.def("elf64_find_section", [](aio_mem_backend_t *b, uint64_t base, const std::string &name) {
        uint64_t addr = 0, size = 0;
        int r = aio_elf64_find_section(b, base, name.c_str(), &addr, &size);
        if (r < 0) throw py::value_error("section not found");
        return py::make_tuple(addr, size);
    }, "Find section by name", py::arg("backend"), py::arg("base"), py::arg("name"));
}