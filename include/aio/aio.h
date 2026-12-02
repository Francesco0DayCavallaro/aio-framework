#ifndef AIO_H
#define AIO_H

/**
 * @file aio.h
 * @brief AIO Framework - Core types, error handling, version
 *
 * All-In-One Binary Analysis Framework
 * Unifies: ELF Stub Generator, Ghidra Triage, Heap Visualizer, Shellcode Kit
 */

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Version
 * ==========================================================================*/
#define AIO_VERSION_MAJOR 1
#define AIO_VERSION_MINOR 0
#define AIO_VERSION_PATCH 0
#define AIO_VERSION_STRING "1.0.0"

/** Get version as integer (major*10000 + minor*100 + patch) */
int aio_version(void);

/** Get version string */
const char *aio_version_string(void);

/* ============================================================================
 * Error Handling
 * ==========================================================================*/
typedef enum {
    AIO_OK              = 0,
    AIO_ERR_NOMEM       = -1,   // Out of memory
    AIO_ERR_INVAL       = -2,   // Invalid argument
    AIO_ERR_PERM        = -3,   // Permission denied
    AIO_ERR_NOSYM       = -4,   // Missing symbols/debug info
    AIO_ERR_PARSE       = -5,   // Parsing failed
    AIO_ERR_VERSION     = -6,   // Unsupported version
    AIO_ERR_BACKEND     = -7,   // Backend error (ptrace, file I/O)
    AIO_ERR_NOTFOUND    = -8,   // Not found (arena, cache, symbol)
    AIO_ERR_EXEC        = -9,   // External command failed
    AIO_ERR_UNSUPPORTED = -10,  // Feature not supported on this platform
} aio_error_t;

/** Get error string */
const char *aio_strerror(aio_error_t err);

/** Get last error (thread-local) */
aio_error_t aio_last_error(void);

/** Set last error (internal use) */
void aio_set_error(aio_error_t err);

/* ============================================================================
 * Architecture Abstraction
 * ==========================================================================*/
typedef enum {
    AIO_ARCH_UNKNOWN = 0,
    AIO_ARCH_X86_64  = 1,
    AIO_ARCH_AARCH64 = 2,
    AIO_ARCH_ARM     = 3,
    AIO_ARCH_RISCV64 = 4,
} aio_arch_t;

/** Parse architecture string ("x86_64", "aarch64", "arm", "riscv64") */
aio_arch_t aio_arch_from_string(const char *str);

/** Get architecture name */
const char *aio_arch_to_string(aio_arch_t arch);

/** Get architecture pointer size (4 or 8) */
size_t aio_arch_ptr_size(aio_arch_t arch);

/** Get architecture endianness (0=little, 1=big) */
int aio_arch_is_big_endian(aio_arch_t arch);

/* ============================================================================
 * Memory Backend (unified read interface)
 * ==========================================================================*/
typedef struct aio_mem_backend aio_mem_backend_t;

typedef enum {
    AIO_MEM_BACKEND_PTRACE   = 1,  // Live process via ptrace
    AIO_MEM_BACKEND_PROC     = 2,  // /proc/pid/mem
    AIO_MEM_BACKEND_CORE     = 3,  // ELF coredump
    AIO_MEM_BACKEND_VMCORE   = 4,  // Kernel vmcore (kdump)
    AIO_MEM_BACKEND_FILE     = 5,  // Raw file (ELF, binary)
    AIO_MEM_BACKEND_MEMFD    = 6,  // memfd_create
} aio_mem_backend_type_t;

/** Open memory backend */
aio_mem_backend_t *aio_mem_open(aio_mem_backend_type_t type, const char *path, int pid);

/** Close memory backend */
void aio_mem_close(aio_mem_backend_t *backend);

/** Read memory from backend */
ssize_t aio_mem_read(aio_mem_backend_t *backend, uint64_t addr, void *buf, size_t len);

/** Get backend type */
aio_mem_backend_type_t aio_mem_type(const aio_mem_backend_t *backend);

/* ============================================================================
 * ELF Parsing (common)
 * ==========================================================================*/
typedef struct aio_elf aio_elf_t;

/** Open ELF from memory backend */
aio_elf_t *aio_elf_open(aio_mem_backend_t *mem);

/** Open ELF from file */
aio_elf_t *aio_elf_open_file(const char *path);

/** Close ELF */
void aio_elf_close(aio_elf_t *elf);

/** Get ELF architecture */
aio_arch_t aio_elf_arch(const aio_elf_t *elf);

/** Get ELF entry point */
uint64_t aio_elf_entry(const aio_elf_t *elf);

/** Get ELF endianness */
int aio_elf_is_big_endian(const aio_elf_t *elf);

/** Iterate program headers */
typedef int (*aio_elf_phdr_cb)(uint64_t vaddr, uint64_t paddr, uint64_t memsz,
                                uint64_t filesz, int prot, int type, void *user);
void aio_elf_iter_phdrs(const aio_elf_t *elf, aio_elf_phdr_cb cb, void *user);

/** Iterate section headers */
typedef int (*aio_elf_shdr_cb)(const char *name, uint64_t addr, uint64_t size,
                                int type, int flags, void *user);
void aio_elf_iter_shdrs(const aio_elf_t *elf, aio_elf_shdr_cb cb, void *user);

/** Resolve symbol by name */
uint64_t aio_elf_sym_addr(const aio_elf_t *elf, const char *name);

#ifdef __cplusplus
}
#endif

#endif /* AIO_H */