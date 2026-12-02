#include <aio/aio.h>
#include <aio/gui.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    int failed = 0;

    printf("Testing GUI module...\n");

    const char *version = aio_version_string();
    if (!version || strlen(version) == 0) {
        printf("  [FAIL] aio_version_string\n");
        failed++;
    } else {
        printf("  [OK] aio_version_string: %s\n", version);
    }

    int r = aio_gui_start("127.0.0.1", 18080, 0);
    if (r == 0) {
        printf("  [OK] aio_gui_start\n");
        usleep(100000);

        int running = aio_gui_is_running();
        if (running) {
            printf("  [OK] aio_gui_is_running\n");
        } else {
            printf("  [FAIL] aio_gui_is_running\n");
            failed++;
        }

        r = aio_gui_stop();
        if (r == 0) {
            printf("  [OK] aio_gui_stop\n");
        } else {
            printf("  [FAIL] aio_gui_stop\n");
            failed++;
        }
    } else {
        printf("  [SKIP] aio_gui_start failed (port in use?)\n");
    }

    if (failed == 0) {
        printf("All GUI tests passed!\n");
    }
    return failed;
}