#include <aio/aio.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/mman.h>

struct aio_mem_backend {
    aio_mem_backend_type_t type;
    int fd;              // File descriptor (file, core, vmcore)
    int pid;             // Process ID (ptrace)
    uint8_t *mapped;     // Memory-mapped file
    size_t mapped_size;  // Size of mapping
    void *extra;         // Backend-specific data
};

aio_mem_backend_t *aio_mem_open(aio_mem_backend_type_t type, const char *path, int pid) {
    aio_mem_backend_t *backend = calloc(1, sizeof(aio_mem_backend_t));
    if (!backend) { aio_set_error(AIO_ERR_NOMEM); return NULL; }
    backend->type = type;
    backend->pid = pid;

    switch (type) {
        case AIO_MEM_BACKEND_FILE: {
            backend->fd = open(path, O_RDONLY);
            if (backend->fd < 0) { aio_set_error(AIO_ERR_BACKEND); free(backend); return NULL; }
            break;
        }
        case AIO_MEM_BACKEND_CORE: {
            backend->fd = open(path, O_RDONLY);
            if (backend->fd < 0) { aio_set_error(AIO_ERR_BACKEND); free(backend); return NULL; }
            break;
        }
        case AIO_MEM_BACKEND_VMCORE: {
            backend->fd = open(path, O_RDONLY);
            if (backend->fd < 0) { aio_set_error(AIO_ERR_BACKEND); free(backend); return NULL; }
            break;
        }
        case AIO_MEM_BACKEND_PTRACE: {
            if (pid <= 0) { aio_set_error(AIO_ERR_INVAL); free(backend); return NULL; }
            if (ptrace(PTRACE_ATTACH, pid, NULL, NULL) < 0) {
                aio_set_error(AIO_ERR_PERM); free(backend); return NULL;
            }
            int status;
            waitpid(pid, &status, 0);
            break;
        }
        default: {
            aio_set_error(AIO_ERR_UNSUPPORTED); free(backend); return NULL;
        }
    }
    return backend;
}

void aio_mem_close(aio_mem_backend_t *backend) {
    if (!backend) return;
    if (backend->type == AIO_MEM_BACKEND_PTRACE && backend->pid > 0) {
        ptrace(PTRACE_DETACH, backend->pid, NULL, NULL);
    }
    if (backend->fd >= 0) close(backend->fd);
    if (backend->mapped) munmap(backend->mapped, backend->mapped_size);
    free(backend);
}

ssize_t aio_mem_read(aio_mem_backend_t *backend, uint64_t addr, void *buf, size_t len) {
    switch (backend->type) {
        case AIO_MEM_BACKEND_FILE:
        case AIO_MEM_BACKEND_CORE:
        case AIO_MEM_BACKEND_VMCORE: {
            off_t off = lseek(backend->fd, addr, SEEK_SET);
            if (off < 0) return -1;
            return read(backend->fd, buf, len);
        }
        case AIO_MEM_BACKEND_PTRACE: {
            size_t read = 0;
            uint8_t *dst = buf;
            while (read < len) {
                errno = 0;
                long word = ptrace(PTRACE_PEEKDATA, backend->pid, addr + read, NULL);
                if (errno) break;
                size_t chunk = (len - read >= sizeof(long)) ? sizeof(long) : (len - read);
                memcpy(dst + read, &word, chunk);
                read += chunk;
            }
            return read > 0 ? (ssize_t)read : -1;
        }
        default:
            return -1;
    }
}

aio_mem_backend_type_t aio_mem_type(const aio_mem_backend_t *backend) {
    return backend->type;
}