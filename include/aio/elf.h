#ifndef AIO_ELF_H
#define AIO_ELF_H

/**
 * @file elf.h
 * @brief Freestanding ELF Stub Generator
 *
 * Generates minimal, freestanding ELF binaries for x86_64 and AArch64.
 * No libc, no runtime, no dependencies - just raw syscalls.
 */

#include <aio/aio.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Configuration
 * ==========================================================================*/
typedef enum {
    AIO_ELF_STUB_X86_64  = 1,
    AIO_ELF_STUB_AARCH64 = 2,
} aio_elf_stub_arch_t;

typedef struct {
    aio_elf_stub_arch_t arch;
    const char *output_path;
    int strip;              // Strip symbols (default: 1)
    int inspect;            // Print disassembly after build (default: 0)
} aio_elf_stub_config_t;

/* ============================================================================
 * API
 * ==========================================================================*/

/**
 * Generate a freestanding ELF stub.
 *
 * The stub performs:
 *   - write(1, "freestanding ELF stub\n", ...)
 *   - mmap(4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0)
 *   - memset(page, 0xAA, 4096)
 *   - exit(0)
 *
 * @param config Configuration (arch, output_path, flags)
 * @return AIO_OK on success, error code on failure
 */
aio_error_t aio_elf_stub_generate(const aio_elf_stub_config_t *config);

/**
 * Generate freestanding ELF with custom entry code.
 *
 * @param arch Target architecture
 * @param output_path Output ELF path
 * @param entry_asm Assembly code for _start (null = default stub)
 * @param entry_asm_len Length of entry_asm
 * @return AIO_OK on success
 */
aio_error_t aio_elf_stub_generate_custom(aio_elf_stub_arch_t arch,
                                          const char *output_path,
                                          const char *entry_asm,
                                          size_t entry_asm_len);

/** Default configuration initializer */
#define AIO_ELF_STUB_CONFIG_DEFAULT { \
    .arch = AIO_ELF_STUB_X86_64, \
    .output_path = "freestanding.elf", \
    .strip = 1, \
    .inspect = 0 \
}

#ifdef __cplusplus
}
#endif

#endif /* AIO_ELF_H */