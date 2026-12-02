#include <pybind11/pybind11.h>
#include <aio/elf.h>

namespace py = pybind11;

PYBIND11_MODULE(aio_elf_stub, m) {
    m.doc() = "AIO ELF Stub Generator bindings";

    py::enum_<aio_elf_stub_arch_t>(m, "Arch")
        .value("X86_64", AIO_ELF_STUB_X86_64)
        .value("AARCH64", AIO_ELF_STUB_AARCH64)
        .export_values();

    py::class_<aio_elf_stub_config_t>(m, "Config")
        .def(py::init<>())
        .def_readwrite("arch", &aio_elf_stub_config_t::arch)
        .def_readwrite("output_path", &aio_elf_stub_config_t::output_path)
        .def_readwrite("strip", &aio_elf_stub_config_t::strip)
        .def_readwrite("inspect", &aio_elf_stub_config_t::inspect);

    m.def("generate", [](const aio_elf_stub_config_t &cfg) {
        aio_error_t err = aio_elf_stub_generate(&cfg);
        if (err != AIO_OK) throw py::runtime_error(aio_strerror(err));
        return cfg.output_path;
    }, "Generate freestanding ELF stub", py::arg("config"));

    m.def("generate_simple", [](aio_elf_stub_arch_t arch, const std::string &output, bool strip, bool inspect) {
        aio_elf_stub_config_t cfg = {arch, output.c_str(), strip, inspect};
        aio_error_t err = aio_elf_stub_generate(&cfg);
        if (err != AIO_OK) throw py::runtime_error(aio_strerror(err));
        return output;
    }, "Generate ELF stub (simple)", py::arg("arch"), py::arg("output"), py::arg("strip") = true, py::arg("inspect") = false);
}