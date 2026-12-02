#include <aio/aio.h>
#include <aio/shellcode.h>

/* Shellcode templates - additional architectures */

const uint8_t aio_sc_arm_execve[] = {
    /* ARM32 execve("/bin/sh") - placeholder */
    0x00, 0x00, 0x00, 0x00
};

const uint8_t aio_sc_riscv64_execve[] = {
    /* RISC-V64 execve("/bin/sh") - placeholder */
    0x00, 0x00, 0x00, 0x00
};

const uint8_t *aio_sc_get_template(aio_arch_t arch, aio_sc_template_t type, size_t *out_len) {
    switch (arch) {
        case AIO_ARCH_X86_64:
            if (type == AIO_SC_TEMPLATE_EXECVE) { *out_len = 27; return NULL; }
            break;
        case AIO_ARCH_AARCH64:
            if (type == AIO_SC_TEMPLATE_EXECVE) { *out_len = 44; return NULL; }
            break;
        case AIO_ARCH_ARM:
            if (type == AIO_SC_TEMPLATE_EXECVE) { *out_len = sizeof(aio_sc_arm_execve); return aio_sc_arm_execve; }
            break;
        case AIO_ARCH_RISCV64:
            if (type == AIO_SC_TEMPLATE_EXECVE) { *out_len = sizeof(aio_sc_riscv64_execve); return aio_sc_riscv64_execve; }
            break;
        default: break;
    }
    return NULL;
}