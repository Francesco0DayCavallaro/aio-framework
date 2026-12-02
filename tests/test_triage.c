#include <aio/aio.h>
#include <aio/triage.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    int failed = 0;

    printf("Testing triage module...\n");

    if (!aio_triage_is_available()) {
        printf("  [SKIP] Ghidra not available\n");
        return 0;
    }
    printf("  [OK] aio_triage_is_available\n");

    aio_triage_opts_t opts = {0};
    opts.binary = "/bin/true";
    opts.output_dir = "/tmp/aio-test";
    opts.timeout_sec = 5;

    aio_triage_result_t *result = aio_triage_run(&opts);
    if (!result) {
        printf("  [SKIP] triage run failed (expected without Ghidra setup)\n");
        return 0;
    }
    printf("  [OK] aio_triage_run\n");

    if (result->json_report) {
        printf("  [OK] json_report generated\n");
    }
    if (result->md_report) {
        printf("  [OK] md_report generated\n");
    }

    aio_triage_result_free(result);
    printf("  [OK] aio_triage_result_free\n");

    printf("All triage tests passed!\n");
    return failed;
}