#include <aio/aio.h>
#include <aio/elf.h>
#include <stdio.h>
#include <assert.h>
#include <unistd.h>

int main(void) {
    printf("Testing ELF Stub Generator...\n");

    aio_elf_stub_config_t cfg = {
        .arch = AIO_ELF_STUB_X86_64,
        .output_path = "/tmp/test_stub_x86_64.elf",
        .strip = 1,
        .inspect = 0
    };

    aio_error_t err = aio_elf_stub_generate(&cfg);
    assert(err == AIO_OK);
    printf("[OK] x86_64 ELF stub generated\n");

    cfg.arch = AIO_ELF_STUB_AARCH64;
    cfg.output_path = "/tmp/test_stub_aarch64.elf";
    err = aio_elf_stub_generate(&cfg);
    assert(err == AIO_OK);
    printf("[OK] AArch64 ELF stub generated\n");

    printf("All ELF stub tests passed!\n");
    return 0;
}