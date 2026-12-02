#include <aio/aio.h>
#include <aio/elf.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* x86_64 start.S - minimal freestanding entry */
static const char x86_64_start_asm[] =
    ".section .text\n"
    ".global _start\n"
    "_start:\n"
    "    mov $1, %rax          # sys_write\n"
    "    mov $1, %rdi          # fd=stdout\n"
    "    lea msg(%rip), %rsi   # buffer\n"
    "    mov $21, %rdx         # length\n"
    "    syscall\n"
    "    mov $9, %rax          # sys_mmap\n"
    "    xor %rdi, %rdi        # addr=0\n"
    "    mov $4096, %rsi       # length\n"
    "    mov $3, %rdx          # PROT_READ|PROT_WRITE\n"
    "    mov $0x22, %r10       # MAP_PRIVATE|MAP_ANONYMOUS\n"
    "    mov $-1, %r8          # fd=-1\n"
    "    xor %r9, %r9          # offset=0\n"
    "    syscall\n"
    "    cmp $-4096, %rax\n"
    "    jg 1f\n"
    "    mov %rax, %rdi        # page\n"
    "    mov $0xAA, %sil       # fill byte\n"
    "    mov $4096, %rdx       # size\n"
    "    call memset\n"
    "1:\n"
    "    mov $60, %rax         # sys_exit\n"
    "    xor %rdi, %rdi        # code=0\n"
    "    syscall\n"
    "memset:\n"
    "    mov %rdi, %rax\n"
    "    mov %rdx, %rcx\n"
    "    rep stosb\n"
    "    ret\n"
    "msg: .ascii \"freestanding ELF stub\\n\"\n";

/* AArch64 start.S - minimal freestanding entry */
static const char aarch64_start_asm[] =
    ".section .text\n"
    ".global _start\n"
    "_start:\n"
    "    mov x0, #1              // fd=stdout\n"
    "    adr x1, msg             // buffer\n"
    "    mov x2, #21             // length\n"
    "    mov x8, #64             // sys_write\n"
    "    svc #0\n"
    "    mov x0, #0              // addr=0\n"
    "    mov x1, #4096           // length\n"
    "    mov x2, #3              // PROT_READ|PROT_WRITE\n"
    "    mov x3, #0x22           // MAP_PRIVATE|MAP_ANONYMOUS\n"
    "    mov x4, #-1             // fd=-1\n"
    "    mov x5, #0              // offset=0\n"
    "    mov x8, #222            // sys_mmap\n"
    "    svc #0\n"
    "    cmp x0, #-4096\n"
    "    b.gt 1f\n"
    "    mov x1, #0xAA           // fill byte\n"
    "    mov x2, #4096           // size\n"
    "    bl memset\n"
    "1:\n"
    "    mov x0, #0              // code=0\n"
    "    mov x8, #93             // sys_exit\n"
    "    svc #0\n"
    "memset:\n"
    "    mov x3, x0\n"
    "    mov w4, w2\n"
    "2:  strb w1, [x3], #1\n"
    "    subs w4, w4, #1\n"
    "    b.ne 2b\n"
    "    ret\n"
    "msg: .ascii \"freestanding ELF stub\\n\"\n";

/* Linker script for x86_64 */
static const char x86_64_linker_ld[] =
    "ENTRY(_start)\n"
    "SECTIONS\n"
    "{\n"
    "    . = 0x400000;\n"
    "    .text : { *(.text) }\n"
    "    .rodata : { *(.rodata*) }\n"
    "    .data : { *(.data) }\n"
    "    .bss : { *(.bss) }\n"
    "}\n";

/* Linker script for AArch64 */
static const char aarch64_linker_ld[] =
    "ENTRY(_start)\n"
    "SECTIONS\n"
    "{\n"
    "    . = 0x400000;\n"
    "    .text : { *(.text) }\n"
    "    .rodata : { *(.rodata*) }\n"
    "    .data : { *(.data) }\n"
    "    .bss : { *(.bss) }\n"
    "}\n";

static int write_file(const char *path, const char *content) {
    FILE *f = fopen(path, "w");
    if (!f) return -1;
    fputs(content, f);
    fclose(f);
    return 0;
}

static int run_cmd(const char *cmd) {
    int ret = system(cmd);
    return (ret == 0) ? 0 : -1;
}

aio_error_t aio_elf_stub_generate(const aio_elf_stub_config_t *config) {
    if (!config || !config->output_path) return AIO_ERR_INVAL;

    const char *arch_name = (config->arch == AIO_ELF_STUB_AARCH64) ? "aarch64" : "x86_64";
    const char *start_asm = (config->arch == AIO_ELF_STUB_AARCH64) ? aarch64_start_asm : x86_64_start_asm;
    const char *linker_ld = (config->arch == AIO_ELF_STUB_AARCH64) ? aarch64_linker_ld : x86_64_linker_ld;
    const char *cc = (config->arch == AIO_ELF_STUB_AARCH64) ? "aarch64-linux-gnu-gcc" : "x86_64-linux-gnu-gcc";
    const char *ld = (config->arch == AIO_ELF_STUB_AARCH64) ? "aarch64-linux-gnu-ld" : "x86_64-linux-gnu-ld";
    const char *objcopy = (config->arch == AIO_ELF_STUB_AARCH64) ? "aarch64-linux-gnu-objcopy" : "x86_64-linux-gnu-objcopy";

    char tmpdir[256];
    snprintf(tmpdir, sizeof(tmpdir), "/tmp/aio_elf_stub_%d", getpid());
    mkdir(tmpdir, 0700);

    char start_s[256], linker_ld_path[256], elf_path[256], obj_path[256];
    snprintf(start_s, sizeof(start_s), "%s/start.S", tmpdir);
    snprintf(linker_ld_path, sizeof(linker_ld_path), "%s/linker.ld", tmpdir);
    snprintf(obj_path, sizeof(obj_path), "%s/start.o", tmpdir);
    snprintf(elf_path, sizeof(elf_path), "%s/stub.elf", tmpdir);

    if (write_file(start_s, start_asm) != 0) return AIO_ERR_BACKEND;
    if (write_file(linker_ld_path, linker_ld) != 0) return AIO_ERR_BACKEND;

    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "%s -ffreestanding -nostdlib -c -o %s %s", cc, obj_path, start_s);
    if (run_cmd(cmd) != 0) return AIO_ERR_EXEC;

    snprintf(cmd, sizeof(cmd), "%s -static -nostdlib -T %s -o %s %s", ld, linker_ld_path, elf_path, obj_path);
    if (run_cmd(cmd) != 0) return AIO_ERR_EXEC;

    if (config->strip) {
        char strip_cmd[256];
        snprintf(strip_cmd, sizeof(strip_cmd), "%s-strip --strip-all %s",
                 (config->arch == AIO_ELF_STUB_AARCH64) ? "aarch64-linux-gnu" : "x86_64-linux-gnu", elf_path);
        run_cmd(strip_cmd);
    }

    if (config->inspect) {
        char inspect_cmd[512];
        snprintf(inspect_cmd, sizeof(inspect_cmd), "readelf -l %s && objdump -d %s", elf_path, elf_path);
        run_cmd(inspect_cmd);
    }

    /* Copy to final destination */
    FILE *src = fopen(elf_path, "rb");
    FILE *dst = fopen(config->output_path, "wb");
    if (!src || !dst) { if (src) fclose(src); if (dst) fclose(dst); return AIO_ERR_BACKEND; }
    char buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), src)) > 0) fwrite(buf, 1, n, dst);
    fclose(src); fclose(dst);

    /* Cleanup */
    snprintf(cmd, sizeof(cmd), "rm -rf %s", tmpdir);
    run_cmd(cmd);

    return AIO_OK;
}

aio_error_t aio_elf_stub_generate_custom(aio_elf_stub_arch_t arch,
                                          const char *output_path,
                                          const char *entry_asm,
                                          size_t entry_asm_len) {
    (void)arch; (void)output_path; (void)entry_asm; (void)entry_asm_len;
    return AIO_ERR_UNSUPPORTED;  // TODO: implement custom entry
}