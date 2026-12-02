#include <aio/aio.h>
#include <aio/heap.h>
#include <elf.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

struct aio_heap_core_data {
    int fd;
    Elf64_Ehdr ehdr;
    Elf64_Phdr *phdrs;
    size_t phdr_count;
    uint8_t *mapped;
    size_t mapped_size;
};

static int core_load_phdrs(struct aio_heap_core_data *core) {
    if (core->ehdr.e_phoff == 0 || core->ehdr.e_phnum == 0) return -1;
    if (core->ehdr.e_phentsize != sizeof(Elf64_Phdr)) return -1;

    off_t off = lseek(core->fd, core->ehdr.e_phoff, SEEK_SET);
    if (off < 0) return -1;

    core->phdr_count = core->ehdr.e_phnum;
    core->phdrs = malloc(core->phdr_count * sizeof(Elf64_Phdr));
    if (!core->phdrs) return -1;

    ssize_t n = read(core->fd, core->phdrs, core->phdr_count * sizeof(Elf64_Phdr));
    return n == (ssize_t)(core->phdr_count * sizeof(Elf64_Phdr)) ? 0 : -1;
}

static uint64_t core_vaddr_to_offset(struct aio_heap_core_data *core, uint64_t vaddr) {
    for (size_t i = 0; i < core->phdr_count; i++) {
        Elf64_Phdr *ph = &core->phdrs[i];
        if (ph->p_type == PT_LOAD &&
            vaddr >= ph->p_vaddr &&
            vaddr < ph->p_vaddr + ph->p_memsz) {
            return ph->p_offset + (vaddr - ph->p_vaddr);
        }
    }
    return (uint64_t)-1;
}

aio_heap_core_t *aio_heap_core_open(const char *path) {
    aio_heap_core_t *core = calloc(1, sizeof(*core));
    if (!core) return NULL;

    core->fd = open(path, O_RDONLY);
    if (core->fd < 0) { free(core); return NULL; }

    if (read(core->fd, &core->ehdr, sizeof(Elf64_Ehdr)) != sizeof(Elf64_Ehdr)) {
        close(core->fd); free(core); return NULL;
    }

    if (memcmp(core->ehdr.e_ident, ELFMAG, SELFMAG) != 0 ||
        core->ehdr.e_ident[EI_CLASS] != ELFCLASS64) {
        close(core->fd); free(core); return NULL;
    }

    if (core_load_phdrs(core) < 0) {
        aio_heap_core_close(core);
        return NULL;
    }

    return core;
}

void aio_heap_core_close(aio_heap_core_t *core) {
    if (!core) return;
    if (core->phdrs) free(core->phdrs);
    if (core->mapped) munmap(core->mapped, core->mapped_size);
    if (core->fd >= 0) close(core->fd);
    free(core);
}

ssize_t aio_heap_core_read(aio_heap_core_t *core, uint64_t addr, void *buf, size_t len) {
    uint64_t offset = core_vaddr_to_offset(core, addr);
    if (offset == (uint64_t)-1) return -1;

    off_t off = lseek(core->fd, offset, SEEK_SET);
    if (off < 0) return -1;
    return read(core->fd, buf, len);
}

int aio_heap_core_map(aio_heap_core_t *core, uint64_t addr, size_t len, void **out) {
    uint64_t offset = core_vaddr_to_offset(core, addr);
    if (offset == (uint64_t)-1) return -1;

    *out = mmap(NULL, len, PROT_READ, MAP_PRIVATE, core->fd, offset);
    return *out == MAP_FAILED ? -1 : 0;
}