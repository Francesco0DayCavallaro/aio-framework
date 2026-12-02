#include <aio/aio.h>
#include <aio/shellcode.h>

/* Decoder stubs for additional encoders/architectures */

const uint8_t aio_sc_x86_64_decoder_add[] = {
    0x48, 0x31, 0xc9,           // xor rcx, rcx
    0x48, 0xff, 0xc1,           // inc rcx
    0x48, 0x8d, 0x3d, 0x00, 0x00, 0x00, 0x00,
    0xb0, 0x00,                 // mov al, key
    0x28, 0x07,                 // sub [rdi], al
    0x48, 0xff, 0xc7,
    0xe2, 0xf8,
    0xff, 0xe7
};

const uint8_t aio_sc_x86_64_decoder_rol[] = {
    0x48, 0x31, 0xc9,
    0x48, 0xff, 0xc1,
    0x48, 0x8d, 0x3d, 0x00, 0x00, 0x00, 0x00,
    0xb0, 0x00,
    0xd0, 0xe8,                 // shr al, cl (rol decode)
    0x48, 0xff, 0xc7,
    0xe2, 0xf8,
    0xff, 0xe7
};

const uint8_t aio_sc_aarch64_decoder_add[] = {
    0xd2, 0x80, 0x00, 0x49,
    0x91, 0x00, 0x02, 0x49,
    0x10, 0x00, 0x00, 0x58,
    0xd2, 0x80, 0x00, 0x88,
    0x8b, 0x00, 0x00, 0x48,   // sub w8, w8, [x8]
    0xf8, 0x00, 0x00, 0xb8,
    0x91, 0x00, 0x02, 0x08,
    0xd1, 0xff, 0xff, 0xeb,
    0xd6, 0x1f, 0x01, 0x00
};

const uint8_t *aio_sc_get_decoder_stub(aio_arch_t arch, aio_sc_encoder_type_t type, size_t *out_len) {
    switch (arch) {
        case AIO_ARCH_X86_64:
            if (type == AIO_SC_ENC_ADD) { *out_len = sizeof(aio_sc_x86_64_decoder_add); return aio_sc_x86_64_decoder_add; }
            if (type == AIO_SC_ENC_ROL) { *out_len = sizeof(aio_sc_x86_64_decoder_rol); return aio_sc_x86_64_decoder_rol; }
            break;
        case AIO_ARCH_AARCH64:
            if (type == AIO_SC_ENC_ADD) { *out_len = sizeof(aio_sc_aarch64_decoder_add); return aio_sc_aarch64_decoder_add; }
            break;
        default: break;
    }
    return NULL;
}