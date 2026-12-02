#include <aio/aio.h>
#include <aio/heap.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

struct aio_heap_ptrace_data {
    int pid;
    int attached;
};

int aio_heap_ptrace_attach(int pid) {
    if (ptrace(PTRACE_ATTACH, pid, NULL, NULL) < 0) return -1;
    int status;
    waitpid(pid, &status, 0);
    return 0;
}

int aio_heap_ptrace_detach(int pid) {
    return ptrace(PTRACE_DETACH, pid, NULL, NULL);
}

ssize_t aio_heap_ptrace_read(int pid, uint64_t addr, void *buf, size_t len) {
    size_t read = 0;
    uint8_t *dst = buf;
    while (read < len) {
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, pid, addr + read, NULL);
        if (errno) break;
        size_t chunk = (len - read >= sizeof(long)) ? sizeof(long) : (len - read);
        memcpy(dst + read, &word, chunk);
        read += chunk;
    }
    return read > 0 ? (ssize_t)read : -1;
}

int aio_heap_ptrace_write(int pid, uint64_t addr, const void *buf, size_t len) {
    size_t written = 0;
    const uint8_t *src = buf;
    while (written < len) {
        long word = 0;
        size_t chunk = (len - written >= sizeof(long)) ? sizeof(long) : (len - written);
        memcpy(&word, src + written, chunk);
        if (ptrace(PTRACE_POKEDATA, pid, addr + written, (void *)word) < 0) break;
        written += chunk;
    }
    return written > 0 ? (ssize_t)written : -1;
}

void *aio_heap_ptrace_backend_init(aio_heap_ctx_t *ctx) {
    struct aio_heap_ptrace_data *data = calloc(1, sizeof(*data));
    if (!data) return NULL;
    data->pid = ((aio_mem_backend_t *)ctx->mem)->pid;
    data->attached = 1;
    return data;
}

void aio_heap_ptrace_backend_fini(void *data) {
    if (data) free(data);
}