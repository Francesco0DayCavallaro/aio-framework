#include <aio/aio.h>

/* Thread-local error storage */
#if defined(_WIN32)
    __declspec(thread) static aio_error_t tls_last_error = AIO_OK;
#else
    _Thread_local static aio_error_t tls_last_error = AIO_OK;
#endif

const char *aio_strerror(aio_error_t err) {
    switch (err) {
        case AIO_OK:              return "Success";
        case AIO_ERR_NOMEM:       return "Out of memory";
        case AIO_ERR_INVAL:       return "Invalid argument";
        case AIO_ERR_PERM:        return "Permission denied";
        case AIO_ERR_NOSYM:       return "Missing symbols/debug info";
        case AIO_ERR_PARSE:       return "Parsing failed";
        case AIO_ERR_VERSION:     return "Unsupported version";
        case AIO_ERR_BACKEND:     return "Backend error";
        case AIO_ERR_NOTFOUND:    return "Not found";
        case AIO_ERR_EXEC:        return "External command failed";
        case AIO_ERR_UNSUPPORTED: return "Feature not supported on this platform";
        default:                  return "Unknown error";
    }
}

aio_error_t aio_last_error(void) {
    return tls_last_error;
}

void aio_set_error(aio_error_t err) {
    tls_last_error = err;
}