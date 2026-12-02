#include <aio/aio.h>
#include <aio/elf.h>
#include <aio/triage.h>
#include <aio/heap.h>
#include <aio/shellcode.h>
#include <aio/gui.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>

static void print_version(void) {
    printf("aio %s\n", aio_version_string());
}

static void print_usage(const char *prog) {
    fprintf(stderr, "Usage: %s <command> [options]\n", prog);
    fprintf(stderr, "\nAll-In-One Binary Analysis Framework\n\n");
    fprintf(stderr, "Commands:\n");
    fprintf(stderr, "  elf-stub    Generate freestanding ELF stub\n");
    fprintf(stderr, "  triage      Run Ghidra headless triage\n");
    fprintf(stderr, "  heap        Analyze heap (glibc/jemalloc/slab)\n");
    fprintf(stderr, "  shellcode   Encode/decode/generate shellcode\n");
    fprintf(stderr, "  gui         Start web-based GUI\n");
    fprintf(stderr, "\nOptions:\n");
    fprintf(stderr, "  -h, --help     Show this help\n");
    fprintf(stderr, "  -v, --version  Show version\n");
    fprintf(stderr, "\nRun '%s <command> --help' for command-specific help\n", prog);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    if (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
        print_usage(argv[0]);
        return 0;
    }
    if (strcmp(argv[1], "-v") == 0 || strcmp(argv[1], "--version") == 0) {
        print_version();
        return 0;
    }

    /* Shift args to remove command */
    const char *cmd = argv[1];
    argc--; argv++;

    if (strcmp(cmd, "elf-stub") == 0) {
        extern int cmd_elf_stub(int argc, char **argv);
        return cmd_elf_stub(argc, argv);
    } else if (strcmp(cmd, "triage") == 0) {
        extern int cmd_triage(int argc, char **argv);
        return cmd_triage(argc, argv);
    } else if (strcmp(cmd, "heap") == 0) {
        extern int cmd_heap(int argc, char **argv);
        return cmd_heap(argc, argv);
    } else if (strcmp(cmd, "shellcode") == 0) {
        extern int cmd_shellcode(int argc, char **argv);
        return cmd_shellcode(argc, argv);
    } else if (strcmp(cmd, "gui") == 0) {
        extern int cmd_gui(int argc, char **argv);
        return cmd_gui(argc, argv);
    } else {
        fprintf(stderr, "Unknown command: %s\n", cmd);
        print_usage(argv[-1]);
        return 1;
    }
}