#include <pybind11/pybind11.h>
#include <pybind11/stl.h>
#include <aio/shellcode.h>

namespace py = pybind11;

PYBIND11_MODULE(aio_shellcode, m) {
    m.doc() = "AIO Shellcode Kit bindings";

    py::enum_<aio_arch_t>(m, "Arch")
        .value("X86_64", AIO_ARCH_X86_64)
        .value("AARCH64", AIO_ARCH_AARCH64)
        .value("ARM", AIO_ARCH_ARM)
        .value("RISCV64", AIO_ARCH_RISCV64)
        .export_values();

    py::enum_<aio_sc_template_t>(m, "Template")
        .value("EXECVE", AIO_SC_TEMPLATE_EXECVE)
        .value("BIND", AIO_SC_TEMPLATE_BIND)
        .value("REVERSE", AIO_SC_TEMPLATE_REVERSE)
        .export_values();

    py::enum_<aio_sc_encoder_type_t>(m, "Encoder")
        .value("XOR", AIO_SC_ENC_XOR)
        .value("ADD", AIO_SC_ENC_ADD)
        .value("ROL", AIO_SC_ENC_ROL)
        .value("ROR", AIO_SC_ENC_ROR)
        .value("POLY", AIO_SC_ENC_POLY)
        .export_values();

    py::class_<aio_sc_template_config_t>(m, "TemplateConfig")
        .def(py::init<>())
        .def_readwrite("arch", &aio_sc_template_config_t::arch)
        .def_readwrite("type", &aio_sc_template_config_t::type)
        .def_readwrite("port", &aio_sc_template_config_t::port)
        .def_readwrite("ip", &aio_sc_template_config_t::ip)
        .def_readwrite("cmd", &aio_sc_template_config_t::cmd);

    py::class_<aio_sc_encoder_ctx_t>(m, "EncoderContext")
        .def(py::init<>())
        .def_readwrite("data", &aio_sc_encoder_ctx_t::data)
        .def_readwrite("len", &aio_sc_encoder_ctx_t::len)
        .def_readwrite("key", &aio_sc_encoder_ctx_t::key)
        .def_readwrite("type", &aio_sc_encoder_ctx_t::type)
        .def_readwrite("bad_bytes", &aio_sc_encoder_ctx_t::bad_bytes)
        .def_readwrite("bad_bytes_len", &aio_sc_encoder_ctx_t::bad_bytes_len);

    m.def("template_generate", [](const aio_sc_template_config_t &cfg) {
        size_t len = 0;
        aio_error_t err = aio_sc_template_generate(&cfg, nullptr, &len);
        if (err != AIO_OK) throw py::runtime_error(aio_strerror(err));

        std::vector<uint8_t> buf(len);
        err = aio_sc_template_generate(&cfg, buf.data(), &len);
        if (err != AIO_OK) throw py::runtime_error(aio_strerror(err));

        return py::bytes(reinterpret_cast<char*>(buf.data()), len);
    }, "Generate shellcode template", py::arg("config"));

    m.def("encode", [](aio_sc_encoder_ctx_t &ctx) {
        aio_error_t err = aio_sc_encode(&ctx);
        if (err != AIO_OK) throw py::runtime_error(aio_strerror(err));
        return py::bytes(reinterpret_cast<char*>(ctx.data), ctx.len);
    }, "Encode shellcode", py::arg("context"));

    m.def("decode", [](aio_sc_encoder_ctx_t &ctx) {
        aio_error_t err = aio_sc_decode(&ctx);
        if (err != AIO_OK) throw py::runtime_error(aio_strerror(err));
        return py::bytes(reinterpret_cast<char*>(ctx.data), ctx.len);
    }, "Decode shellcode", py::arg("context"));

    m.def("polymorphic", [](const py::bytes &data, const std::vector<uint8_t> &bad_bytes) {
        std::vector<uint8_t> in(py::len(data));
        memcpy(in.data(), py::bytes::cast(data).c_str(), in.size());

        std::vector<uint8_t> out(in.size() * 2);
        size_t out_len = out.size();

        aio_error_t err = aio_sc_polymorphic(in.data(), in.size(), bad_bytes.data(), bad_bytes.size(), out.data(), &out_len);
        if (err != AIO_OK) throw py::runtime_error(aio_strerror(err));

        out.resize(out_len);
        return py::bytes(reinterpret_cast<char*>(out.data()), out_len);
    }, "Polymorphic encode (4 layers)", py::arg("data"), py::arg("bad_bytes"));

    m.def("find_key", [](const py::bytes &data, aio_sc_encoder_type_t enc_type, const std::vector<uint8_t> &bad_bytes) {
        std::vector<uint8_t> in(py::len(data));
        memcpy(in.data(), py::bytes::cast(data).c_str(), in.size());

        uint8_t key = 0;
        aio_error_t err = aio_sc_find_key(in.data(), in.size(), enc_type, bad_bytes.data(), bad_bytes.size(), &key);
        if (err != AIO_OK) throw py::runtime_error("No valid key found for bad bytes");
        return key;
    }, "Find encoder key avoiding bad bytes", py::arg("data"), py::arg("encoder"), py::arg("bad_bytes"));

    m.def("decoder_stub", [](aio_arch_t arch, aio_sc_encoder_type_t enc_type, uint8_t key) {
        size_t len = 0;
        aio_error_t err = aio_sc_decoder_stub(arch, enc_type, key, nullptr, &len);
        if (err != AIO_OK) throw py::runtime_error(aio_strerror(err));

        std::vector<uint8_t> buf(len);
        err = aio_sc_decoder_stub(arch, enc_type, key, buf.data(), &len);
        if (err != AIO_OK) throw py::runtime_error(aio_strerror(err));

        return py::bytes(reinterpret_cast<char*>(buf.data()), len);
    }, "Generate decoder stub", py::arg("arch"), py::arg("encoder"), py::arg("key"));

    m.def("bad_bytes_default", []() {
        return std::vector<uint8_t>{0x00, 0x0a, 0x0d};
    }, "Default bad byte set");
}