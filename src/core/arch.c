#include <aio/aio.h>
#include <string.h>

int aio_version(void) {
    return (AIO_VERSION_MAJOR * 10000) + (AIO_VERSION_MINOR * 100) + AIO_VERSION_PATCH;
}

const char *aio_version_string(void) {
    return AIO_VERSION_STRING;
}

aio_arch_t aio_arch_from_string(const char *str) {
    if (!str) return AIO_ARCH_UNKNOWN;
    if (strcmp(str, "x86_64") == 0 || strcmp(str, "amd64") == 0) return AIO_ARCH_X86_64;
    if (strcmp(str, "aarch64") == 0 || strcmp(str, "arm64") == 0) return AIO_ARCH_AARCH64;
    if (strcmp(str, "arm") == 0 || strcmp(str, "arm32") == 0) return AIO_ARCH_ARM;
    if (strcmp(str, "riscv64") == 0) return AIO_ARCH_RISCV64;
    return AIO_ARCH_UNKNOWN;
}

const char *aio_arch_to_string(aio_arch_t arch) {
    switch (arch) {
        case AIO_ARCH_X86_64:  return "x86_64";
        case AIO_ARCH_AARCH64: return "aarch64";
        case AIO_ARCH_ARM:     return "arm";
        case AIO_ARCH_RISCV64: return "riscv64";
        default:               return "unknown";
    }
}

size_t aio_arch_ptr_size(aio_arch_t arch) {
    switch (arch) {
        case AIO_ARCH_X86_64:
        case AIO_ARCH_AARCH64:
        case AIO_ARCH_RISCV64:
            return 8;
        case AIO_ARCH_ARM:
            return 4;
        default:
            return 8;
    }
}

int aio_arch_is_big_endian(aio_arch_t arch) {
    (void)arch;
    return 0;  // All supported archs are little-endian
}