#include <aio/aio.h>
#include <stdio.h>
#include <assert.h>

int main(void) {
    printf("Testing AIO core...\n");

    /* Version */
    int ver = aio_version();
    printf("Version: %d (%s)\n", ver, aio_version_string());
    assert(ver == 10000);

    /* Architecture */
    assert(aio_arch_from_string("x86_64") == AIO_ARCH_X86_64);
    assert(aio_arch_from_string("aarch64") == AIO_ARCH_AARCH64);
    assert(aio_arch_from_string("arm") == AIO_ARCH_ARM);
    assert(aio_arch_from_string("riscv64") == AIO_ARCH_RISCV64);
    assert(aio_arch_from_string("unknown") == AIO_ARCH_UNKNOWN);
    assert(strcmp(aio_arch_to_string(AIO_ARCH_X86_64), "x86_64") == 0);
    assert(aio_arch_ptr_size(AIO_ARCH_X86_64) == 8);
    assert(aio_arch_ptr_size(AIO_ARCH_ARM) == 4);
    printf("Arch tests passed\n");

    /* Error handling */
    aio_set_error(AIO_ERR_INVAL);
    assert(aio_last_error() == AIO_ERR_INVAL);
    assert(strcmp(aio_strerror(AIO_ERR_INVAL), "Invalid argument") == 0);
    aio_set_error(AIO_OK);
    assert(aio_last_error() == AIO_OK);
    printf("Error tests passed\n");

    /* Memory backend - file */
    aio_mem_backend_t *mem = aio_mem_open(AIO_MEM_BACKEND_FILE, "/etc/passwd", 0);
    if (mem) {
        char buf[32];
        ssize_t n = aio_mem_read(mem, 0, buf, sizeof(buf));
        assert(n > 0);
        aio_mem_close(mem);
        printf("Memory backend (file) tests passed\n");
    } else {
        printf("Memory backend (file) skipped (no /etc/passwd)\n");
    }

    printf("All core tests passed!\n");
    return 0;
}