#include <aio/aio.h>
#include <aio/heap.h>
#include <elf.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

struct aio_heap_vmcore_data {
    int fd;
    Elf64_Ehdr ehdr;
    Elf64_Phdr *phdrs;
    size_t phdr_count;
    uint8_t *mapped;
    size_t mapped_size;
    const char *vmlinux_path;
    void *vmlinux_symbols;
};

static int vmcore_load_phdrs(struct aio_heap_vmcore_data *vmcore) {
    if (vmcore->ehdr.e_phoff == 0 || vmcore->ehdr.e_phnum == 0) return -1;
    if (vmcore->ehdr.e_phentsize != sizeof(Elf64_Phdr)) return -1;

    off_t off = lseek(vmcore->fd, vmcore->ehdr.e_phoff, SEEK_SET);
    if (off < 0) return -1;

    vmcore->phdr_count = vmcore->ehdr.e_phnum;
    vmcore->phdrs = malloc(vmcore->phdr_count * sizeof(Elf64_Phdr));
    if (!vmcore->phdrs) return -1;

    ssize_t n = read(vmcore->fd, vmcore->phdrs, vmcore->phdr_count * sizeof(Elf64_Phdr));
    return n == (ssize_t)(vmcore->phdr_count * sizeof(Elf64_Phdr)) ? 0 : -1;
}

static uint64_t vmcore_vaddr_to_offset(struct aio_heap_vmcore_data *vmcore, uint64_t vaddr) {
    for (size_t i = 0; i < vmcore->phdr_count; i++) {
        Elf64_Phdr *ph = &vmcore->phdrs[i];
        if (ph->p_type == PT_LOAD &&
            vaddr >= ph->p_vaddr &&
            vaddr < ph->p_vaddr + ph->p_memsz) {
            return ph->p_offset + (vaddr - ph->p_vaddr);
        }
    }
    return (uint64_t)-1;
}

aio_heap_vmcore_t *aio_heap_vmcore_open(const char *path, const char *vmlinux) {
    aio_heap_vmcore_t *vmcore = calloc(1, sizeof(*vmcore));
    if (!vmcore) return NULL;

    vmcore->fd = open(path, O_RDONLY);
    if (vmcore->fd < 0) { free(vmcore); return NULL; }

    if (read(vmcore->fd, &vmcore->ehdr, sizeof(Elf64_Ehdr)) != sizeof(Elf64_Ehdr)) {
        close(vmcore->fd); free(vmcore); return NULL;
    }

    if (memcmp(vmcore->ehdr.e_ident, ELFMAG, SELFMAG) != 0 ||
        vmcore->ehdr.e_ident[EI_CLASS] != ELFCLASS64) {
        close(vmcore->fd); free(vmcore); return NULL;
    }

    if (vmcore_load_phdrs(vmcore) < 0) {
        aio_heap_vmcore_close(vmcore);
        return NULL;
    }

    if (vmlinux) {
        vmcore->vmlinux_path = strdup(vmlinux);
    }

    return vmcore;
}

void aio_heap_vmcore_close(aio_heap_vmcore_t *vmcore) {
    if (!vmcore) return;
    if (vmcore->phdrs) free(vmcore->phdrs);
    if (vmcore->mapped) munmap(vmcore->mapped, vmcore->mapped_size);
    if (vmcore->vmlinux_path) free((void *)vmcore->vmlinux_path);
    if (vmcore->fd >= 0) close(vmcore->fd);
    free(vmcore);
}

ssize_t aio_heap_vmcore_read(aio_heap_vmcore_t *vmcore, uint64_t addr, void *buf, size_t len) {
    uint64_t offset = vmcore_vaddr_to_offset(vmcore, addr);
    if (offset == (uint64_t)-1) return -1;

    off_t off = lseek(vmcore->fd, offset, SEEK_SET);
    if (off < 0) return -1;
    return read(vmcore->fd, buf, len);
}

uint64_t aio_heap_vmcore_resolve_symbol(aio_heap_vmcore_t *vmcore, const char *name) {
    (void)vmcore; (void)name;
    return 0;
}