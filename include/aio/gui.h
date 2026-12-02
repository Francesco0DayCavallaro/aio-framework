#ifndef AIO_GUI_H
#define AIO_GUI_H

/**
 * @file gui.h
 * @brief Web-based GUI Server
 *
 * Starts a local HTTP server with a web frontend for all AIO modules.
 * Accessible at http://localhost:PORT
 */

#include <aio/aio.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct aio_gui_server aio_gui_server_t;

typedef struct {
    const char *bind_addr;    // Default: "127.0.0.1"
    uint16_t port;            // Default: 8080
    const char *static_dir;   // Optional: override embedded assets
    int open_browser;         // Auto-open browser (default: 1)
    int verbose;              // Log requests
} aio_gui_config_t;

/**
 * Start GUI server (blocks until stopped).
 * @param config Server configuration
 * @return AIO_OK on clean shutdown, error code otherwise
 */
aio_error_t aio_gui_run(const aio_gui_config_t *config);

/**
 * Start GUI server in background thread.
 * @param config Server configuration
 * @param out_server Output server handle (use aio_gui_stop to stop)
 * @return AIO_OK on success
 */
aio_error_t aio_gui_start(const aio_gui_config_t *config, aio_gui_server_t **out_server);

/**
 * Stop background GUI server.
 */
void aio_gui_stop(aio_gui_server_t *server);

/** Default configuration */
#define AIO_GUI_CONFIG_DEFAULT { \
    .bind_addr = "127.0.0.1", \
    .port = 8080, \
    .static_dir = NULL, \
    .open_browser = 1, \
    .verbose = 0 \
}

#ifdef __cplusplus
}
#endif

#endif /* AIO_GUI_H */