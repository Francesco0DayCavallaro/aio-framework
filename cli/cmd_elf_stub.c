#include <aio/aio.h>
#include <aio/elf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>

static void print_usage(const char *prog) {
    fprintf(stderr, "Usage: %s elf-stub [options]\n", prog);
    fprintf(stderr, "\nGenerate freestanding ELF stub\n\n");
    fprintf(stderr, "Options:\n");
    fprintf(stderr, "  -a, --arch ARCH     Architecture: x86_64, aarch64 (default: x86_64)\n");
    fprintf(stderr, "  -o, --output FILE   Output ELF path (default: freestanding.elf)\n");
    fprintf(stderr, "  -s, --strip         Strip symbols (default: yes)\n");
    fprintf(stderr, "  -n, --no-strip      Don't strip symbols\n");
    fprintf(stderr, "  -i, --inspect       Print disassembly after build\n");
    fprintf(stderr, "  -h, --help          Show this help\n");
}

int cmd_elf_stub(int argc, char **argv) {
    static struct option long_opts[] = {
        {"arch",      required_argument, 0, 'a'},
        {"output",    required_argument, 0, 'o'},
        {"strip",     no_argument,       0, 's'},
        {"no-strip",  no_argument,       0, 'n'},
        {"inspect",   no_argument,       0, 'i'},
        {"help",      no_argument,       0, 'h'},
        {0, 0, 0, 0}
    };

    aio_elf_stub_config_t config = AIO_ELF_STUB_CONFIG_DEFAULT;

    int opt;
    while ((opt = getopt_long(argc, argv, "a:o:snih", long_opts, NULL)) != -1) {
        switch (opt) {
            case 'a':
                if (strcmp(optarg, "x86_64") == 0) config.arch = AIO_ELF_STUB_X86_64;
                else if (strcmp(optarg, "aarch64") == 0) config.arch = AIO_ELF_STUB_AARCH64;
                else { fprintf(stderr, "Unknown arch: %s\n", optarg); return 1; }
                break;
            case 'o': config.output_path = optarg; break;
            case 's': config.strip = 1; break;
            case 'n': config.strip = 0; break;
            case 'i': config.inspect = 1; break;
            case 'h': print_usage(argv[0]); return 0;
            default: print_usage(argv[0]); return 1;
        }
    }

    aio_error_t err = aio_elf_stub_generate(&config);
    if (err != AIO_OK) {
        fprintf(stderr, "Error: %s\n", aio_strerror(err));
        return 1;
    }

    printf("[+] Generated: %s\n", config.output_path);
    return 0;
}