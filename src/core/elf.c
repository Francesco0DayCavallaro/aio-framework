#include <aio/aio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

/* Minimal ELF64 parsing - just enough for our needs */
#pragma pack(push, 1)
typedef struct {
    uint8_t  e_ident[16];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
} Elf64_Ehdr;

typedef struct {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
} Elf64_Phdr;

typedef struct {
    uint32_t sh_name;
    uint32_t sh_type;
    uint64_t sh_flags;
    uint64_t sh_addr;
    uint64_t sh_offset;
    uint64_t sh_size;
    uint32_t sh_link;
    uint32_t sh_info;
    uint64_t sh_addralign;
    uint64_t sh_entsize;
} Elf64_Shdr;

typedef struct {
    uint32_t st_name;
    uint8_t  st_info;
    uint8_t  st_other;
    uint16_t st_shndx;
    uint64_t st_value;
    uint64_t st_size;
} Elf64_Sym;
#pragma pack(pop)

struct aio_elf {
    aio_mem_backend_t *mem;
    Elf64_Ehdr ehdr;
    int is_64bit;
    int is_big_endian;
    aio_arch_t arch;
};

static int read_elf_header(aio_elf_t *elf) {
    if (aio_mem_read(elf->mem, 0, &elf->ehdr, sizeof(Elf64_Ehdr)) != sizeof(Elf64_Ehdr))
        return -1;

    if (elf->ehdr.e_ident[0] != 0x7f || elf->ehdr.e_ident[1] != 'E' ||
        elf->ehdr.e_ident[2] != 'L' || elf->ehdr.e_ident[3] != 'F')
        return -1;

    elf->is_64bit = (elf->ehdr.e_ident[4] == 2);
    elf->is_big_endian = (elf->ehdr.e_ident[5] == 2);

    switch (elf->ehdr.e_machine) {
        case 0x3e:  elf->arch = AIO_ARCH_X86_64; break;   // EM_X86_64
        case 0xb7:  elf->arch = AIO_ARCH_AARCH64; break;  // EM_AARCH64
        case 0x28:  elf->arch = AIO_ARCH_ARM; break;      // EM_ARM
        case 0xf3:  elf->arch = AIO_ARCH_RISCV64; break;  // EM_RISCV
        default:    elf->arch = AIO_ARCH_UNKNOWN; break;
    }

    return 0;
}

aio_elf_t *aio_elf_open(aio_mem_backend_t *mem) {
    aio_elf_t *elf = calloc(1, sizeof(aio_elf_t));
    if (!elf) { aio_set_error(AIO_ERR_NOMEM); return NULL; }
    elf->mem = mem;
    if (read_elf_header(elf) != 0) {
        free(elf);
        aio_set_error(AIO_ERR_PARSE);
        return NULL;
    }
    return elf;
}

aio_elf_t *aio_elf_open_file(const char *path) {
    aio_mem_backend_t *mem = aio_mem_open(AIO_MEM_BACKEND_FILE, path, 0);
    if (!mem) return NULL;
    aio_elf_t *elf = aio_elf_open(mem);
    if (!elf) aio_mem_close(mem);
    return elf;
}

void aio_elf_close(aio_elf_t *elf) {
    if (elf) {
        aio_mem_close(elf->mem);
        free(elf);
    }
}

aio_arch_t aio_elf_arch(const aio_elf_t *elf) { return elf->arch; }
uint64_t aio_elf_entry(const aio_elf_t *elf) { return elf->ehdr.e_entry; }
int aio_elf_is_big_endian(const aio_elf_t *elf) { return elf->is_big_endian; }

void aio_elf_iter_phdrs(const aio_elf_t *elf, aio_elf_phdr_cb cb, void *user) {
    if (!elf->is_64bit) return;
    for (uint16_t i = 0; i < elf->ehdr.e_phnum; i++) {
        Elf64_Phdr phdr;
        uint64_t off = elf->ehdr.e_phoff + i * elf->ehdr.e_phentsize;
        if (aio_mem_read(elf->mem, off, &phdr, sizeof(phdr)) != sizeof(phdr)) continue;
        int prot = 0;
        if (phdr.p_flags & 4) prot |= 1;  // PF_R
        if (phdr.p_flags & 2) prot |= 2;  // PF_W
        if (phdr.p_flags & 1) prot |= 4;  // PF_X
        cb(phdr.p_vaddr, phdr.p_paddr, phdr.p_memsz, phdr.p_filesz, prot, phdr.p_type, user);
    }
}

void aio_elf_iter_shdrs(const aio_elf_t *elf, aio_elf_shdr_cb cb, void *user) {
    if (!elf->is_64bit) return;
    for (uint16_t i = 0; i < elf->ehdr.e_shnum; i++) {
        Elf64_Shdr shdr;
        uint64_t off = elf->ehdr.e_shoff + i * elf->ehdr.e_shentsize;
        if (aio_mem_read(elf->mem, off, &shdr, sizeof(shdr)) != sizeof(shdr)) continue;
        cb("", shdr.sh_addr, shdr.sh_size, shdr.sh_type, shdr.sh_flags, user);
    }
}

uint64_t aio_elf_sym_addr(const aio_elf_t *elf, const char *name) {
    /* Simplified - would need strtab parsing */
    (void)elf; (void)name;
    return 0;
}