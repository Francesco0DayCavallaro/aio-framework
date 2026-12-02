#include <aio/aio.h>
#include <aio/triage.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>

static void print_usage(const char *prog) {
    fprintf(stderr, "Usage: %s triage [options]\n", prog);
    fprintf(stderr, "\nRun Ghidra headless triage on a binary\n\n");
    fprintf(stderr, "Options:\n");
    fprintf(stderr, "  -b, --binary FILE    Binary to analyze (required)\n");
    fprintf(stderr, "  -o, --output DIR     Output directory (default: .)\n");
    fprintf(stderr, "  -g, --ghidra PATH    GHIDRA_INSTALL_DIR (default: env var)\n");
    fprintf(stderr, "  -j, --json FILE      Output JSON path\n");
    fprintf(stderr, "  -m, --md FILE        Output Markdown path\n");
    fprintf(stderr, "  -t, --timeout SEC    Timeout in seconds (default: 300)\n");
    fprintf(stderr, "  -h, --help           Show this help\n");
}

int cmd_triage(int argc, char **argv) {
    static struct option long_opts[] = {
        {"binary",   required_argument, 0, 'b'},
        {"output",   required_argument, 0, 'o'},
        {"ghidra",   required_argument, 0, 'g'},
        {"json",     required_argument, 0, 'j'},
        {"md",       required_argument, 0, 'm'},
        {"timeout",  required_argument, 0, 't'},
        {"help",     no_argument,       0, 'h'},
        {0, 0, 0, 0}
    };

    aio_triage_config_t config = AIO_TRIAGE_CONFIG_DEFAULT;
    char *json_path = NULL, *md_path = NULL;

    int opt;
    while ((opt = getopt_long(argc, argv, "b:o:g:j:m:t:h", long_opts, NULL)) != -1) {
        switch (opt) {
            case 'b': config.binary_path = optarg; break;
            case 'o': config.output_dir = optarg; break;
            case 'g': config.ghidra_install = optarg; break;
            case 'j': json_path = optarg; break;
            case 'm': md_path = optarg; break;
            case 't': config.timeout_sec = atoi(optarg); break;
            case 'h': print_usage(argv[0]); return 0;
            default: print_usage(argv[0]); return 1;
        }
    }

    if (!config.binary_path) {
        fprintf(stderr, "Error: --binary required\n");
        print_usage(argv[0]);
        return 1;
    }

    aio_error_t err = aio_triage_run_to_files(&config, json_path, md_path);
    if (err != AIO_OK) {
        fprintf(stderr, "Error: %s\n", aio_strerror(err));
        return 1;
    }

    printf("[+] Triage complete\n");
    if (json_path) printf("    JSON: %s\n", json_path);
    if (md_path) printf("    Markdown: %s\n", md_path);
    return 0;
}