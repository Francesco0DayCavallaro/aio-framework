#include <pybind11/pybind11.h>
#include <aio/gui.h>

namespace py = pybind11;

PYBIND11_MODULE(aio_gui, m) {
    m.doc() = "AIO GUI Server bindings";

    py::class_<aio_gui_config_t>(m, "Config")
        .def(py::init<>())
        .def_readwrite("bind_addr", &aio_gui_config_t::bind_addr)
        .def_readwrite("port", &aio_gui_config_t::port)
        .def_readwrite("static_dir", &aio_gui_config_t::static_dir)
        .def_readwrite("open_browser", &aio_gui_config_t::open_browser)
        .def_readwrite("verbose", &aio_gui_config_t::verbose);

    py::class_<aio_gui_server_t, std::unique_ptr<aio_gui_server_t, py::capsule>>(m, "Server")
        .def(py::init<>())
        .def("__bool__", [](const aio_gui_server_t *s) { return s != nullptr; });

    m.def("run", [](const aio_gui_config_t &cfg) {
        aio_error_t err = aio_gui_run(&cfg);
        if (err != AIO_OK) throw py::runtime_error(aio_strerror(err));
    }, "Start GUI server (blocking)", py::arg("config"));

    m.def("start", [](const aio_gui_config_t &cfg) {
        aio_gui_server_t *server = nullptr;
        aio_error_t err = aio_gui_start(&cfg, &server);
        if (err != AIO_OK) throw py::runtime_error(aio_strerror(err));
        return std::unique_ptr<aio_gui_server_t, py::capsule>(server, [](aio_gui_server_t *p) { aio_gui_stop(p); });
    }, "Start GUI server (background)", py::arg("config"));

    m.def("stop", [](aio_gui_server_t *server) {
        aio_gui_stop(server);
    }, "Stop background GUI server");
}