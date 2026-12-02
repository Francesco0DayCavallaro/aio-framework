# Web GUI

Browser-based interface for AIO Framework at `http://localhost:8080`.

## Features

- **6 Tabs**: ELF Stub, Ghidra Triage, Heap, Shellcode, API, About
- **Real API calls**: Direct C library calls (no CLI subprocess)
- **Zero external deps**: Embedded HTML/CSS/JS, only json-c required
- **Responsive**: Works on mobile/desktop
- **Dark theme**: CSS custom properties

## CLI

```bash
aio gui --port 8080 --bind 127.0.0.1
aio gui --no-browser --verbose
```

## API

```c
#include <aio/gui.h>

aio_gui_config_t config = AIO_GUI_CONFIG_DEFAULT;
config.port = 8080;
config.bind_addr = "127.0.0.1";
config.open_browser = 1;
config.verbose = 0;

// Blocking run
aio_error_t err = aio_gui_run(&config);

// Non-blocking
aio_gui_server_t *server = aio_gui_start(&config);
if (server && aio_gui_is_running(server)) {
    // ...
    aio_gui_stop(server);
}
```

## Tabs

| Tab | Function |
|-----|----------|
| ELF Stub | Generate freestanding binaries |
| Ghidra Triage | Run headless analysis |
| Heap | Analyze heap allocators |
| Shellcode | Encode/decode/generate |
| API | Test REST endpoints |
| About | Version, links, docs |

## REST Endpoints

```
GET  /api/version
POST /api/elf-stub/generate
POST /api/triage/run
POST /api/heap/analyze
POST /api/shellcode/generate
POST /api/shellcode/encode
POST /api/shellcode/decode
POST /api/shellcode/polymorphic
```

## Link

```cmake
target_link_libraries(your_target PRIVATE aio-gui)
```