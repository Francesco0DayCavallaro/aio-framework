#include <pybind11/pybind11.h>
#include <pybind11/stl.h>
#include <aio/triage.h>

namespace py = pybind11;

PYBIND11_MODULE(aio_triage, m) {
    m.doc() = "AIO Ghidra Triage bindings";

    py::class_<aio_triage_config_t>(m, "Config")
        .def(py::init<>())
        .def_readwrite("binary_path", &aio_triage_config_t::binary_path)
        .def_readwrite("output_dir", &aio_triage_config_t::output_dir)
        .def_readwrite("ghidra_install", &aio_triage_config_t::ghidra_install)
        .def_readwrite("delete_project", &aio_triage_config_t::delete_project)
        .def_readwrite("timeout_sec", &aio_triage_config_t::timeout_sec);

    py::class_<aio_triage_metadata_t>(m, "Metadata")
        .def_readonly("architecture", &aio_triage_metadata_t::architecture)
        .def_readonly("endianness", &aio_triage_metadata_t::endianness)
        .def_readonly("entry_point", &aio_triage_metadata_t::entry_point);

    py::class_<aio_triage_segment_t>(m, "Segment")
        .def_readonly("name", &aio_triage_segment_t::name)
        .def_readonly("start", &aio_triage_segment_t::start)
        .def_readonly("end", &aio_triage_segment_t::end)
        .def_readonly("size", &aio_triage_segment_t::size)
        .def_readonly("read", &aio_triage_segment_t::read)
        .def_readonly("write", &aio_triage_segment_t::write)
        .def_readonly("execute", &aio_triage_segment_t::execute);

    py::class_<aio_triage_import_t>(m, "Import")
        .def_readonly("name", &aio_triage_import_t::name)
        .def_readonly("address", &aio_triage_import_t::address);

    py::class_<aio_triage_call_site_t>(m, "CallSite")
        .def_readonly("target_function", &aio_triage_call_site_t::target_function)
        .def_readonly("call_address", &aio_triage_call_site_t::call_address)
        .def_readonly("caller_function", &aio_triage_call_site_t::caller_function);

    py::class_<aio_triage_suspicious_string_t>(m, "SuspiciousString")
        .def_readonly("address", &aio_triage_suspicious_string_t::address)
        .def_readonly("value", &aio_triage_suspicious_string_t::value);

    py::class_<aio_triage_result_t, std::unique_ptr<aio_triage_result_t, py::capsule>>(m, "Result")
        .def(py::init<>())
        .def_readonly("metadata", &aio_triage_result_t::metadata)
        .def_readonly("segments", &aio_triage_result_t::segments)
        .def_readonly("segments_count", &aio_triage_result_t::segments_count)
        .def_readonly("imports", &aio_triage_result_t::imports)
        .def_readonly("imports_count", &aio_triage_result_t::imports_count)
        .def_readonly("call_sites", &aio_triage_result_t::call_sites)
        .def_readonly("call_sites_count", &aio_triage_result_t::call_sites_count)
        .def_readonly("suspicious_strings", &aio_triage_result_t::suspicious_strings)
        .def_readonly("suspicious_strings_count", &aio_triage_result_t::suspicious_strings_count)
        .def("__bool__", [](const aio_triage_result_t *r) { return r != nullptr; });

    m.def("run", [](const aio_triage_config_t &cfg) {
        aio_triage_result_t *result = nullptr;
        aio_error_t err = aio_triage_run(&cfg, &result);
        if (err != AIO_OK) throw py::runtime_error(aio_strerror(err));
        return std::unique_ptr<aio_triage_result_t, py::capsule>(result, [](aio_triage_result_t *p) { aio_triage_result_free(p); });
    }, "Run Ghidra headless triage", py::arg("config"));

    m.def("run_to_files", [](const aio_triage_config_t &cfg, const std::string &json_path, const std::string &md_path) {
        aio_error_t err = aio_triage_run_to_files(&cfg, json_path.empty() ? nullptr : json_path.c_str(), md_path.empty() ? nullptr : md_path.c_str());
        if (err != AIO_OK) throw py::runtime_error(aio_strerror(err));
    }, "Run triage and write output files", py::arg("config"), py::arg("json_path") = "", py::arg("md_path") = "");
}