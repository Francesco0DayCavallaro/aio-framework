#include <aio/aio.h>
#include <aio/gui.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>
#include <signal.h>

static void print_usage(const char *prog) {
    fprintf(stderr, "Usage: %s gui [options]\n", prog);
    fprintf(stderr, "\nStart web-based GUI server\n\n");
    fprintf(stderr, "Options:\n");
    fprintf(stderr, "  -p, --port PORT        Port to listen on (default: 8080)\n");
    fprintf(stderr, "  -b, --bind ADDR        Bind address (default: 127.0.0.1)\n");
    fprintf(stderr, "  --no-browser           Don't auto-open browser\n");
    fprintf(stderr, "  -v, --verbose          Verbose logging\n");
    fprintf(stderr, "  -h, --help             Show this help\n");
}

static volatile int g_running = 1;

static void sigint_handler(int sig) {
    (void)sig;
    g_running = 0;
}

int cmd_gui(int argc, char **argv) {
    static struct option long_opts[] = {
        {"port",       required_argument, 0, 'p'},
        {"bind",       required_argument, 0, 'b'},
        {"no-browser", no_argument,       0, 'n'},
        {"verbose",    no_argument,       0, 'v'},
        {"help",       no_argument,       0, 'h'},
        {0, 0, 0, 0}
    };

    aio_gui_config_t config = AIO_GUI_CONFIG_DEFAULT;

    int opt;
    while ((opt = getopt_long(argc, argv, "p:b:nvh", long_opts, NULL)) != -1) {
        switch (opt) {
            case 'p': config.port = (uint16_t)atoi(optarg); break;
            case 'b': config.bind_addr = optarg; break;
            case 'n': config.open_browser = 0; break;
            case 'v': config.verbose = 1; break;
            case 'h': print_usage(argv[0]); return 0;
            default: print_usage(argv[0]); return 1;
        }
    }

    signal(SIGINT, sigint_handler);
    signal(SIGTERM, sigint_handler);

    printf("Starting AIO GUI on http://%s:%d\n", config.bind_addr, config.port);
    if (config.open_browser) {
        printf("Opening browser...\n");
    }

    aio_error_t err = aio_gui_run(&config);
    if (err != AIO_OK) {
        fprintf(stderr, "Error: %s\n", aio_strerror(err));
        return 1;
    }

    printf("\nGUI stopped.\n");
    return 0;
}