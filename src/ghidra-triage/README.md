# Ghidra Triage

Automated binary analysis via Ghidra headless mode.

## Features

- **Headless execution**: Runs `analyzeHeadless` without GUI
- **Embedded Jython script**: Extracts metadata, imports, call sites, suspicious strings
- **Output formats**: JSON and Markdown reports
- **Configurable**: Timeout, Ghidra path, output directory

## Requirements

- Ghidra installed (set `GHIDRA_INSTALL_DIR` or use `-g`)

## CLI

```bash
aio triage --binary /path/to/binary --output .
aio triage -b /bin/ls -g /opt/ghidra --json report.json --md report.md
```

## API

```c
#include <aio/triage.h>

aio_triage_opts_t opts = {
    .binary = "/path/to/binary",
    .output_dir = ".",
    .ghidra_install_dir = "/opt/ghidra",
    .timeout_sec = 300
};

aio_triage_result_t *result = aio_triage_run(&opts);
if (result) {
    // result->json_report, result->md_report
    aio_triage_result_free(result);
}
```

## Report Contents

- **Metadata**: Arch, entry point, sections, symbols
- **Imports**: External functions called
- **Call sites**: Function calls with addresses
- **Suspicious strings**: URLs, IPs, paths, crypto constants, shell commands

## Link

```cmake
target_link_libraries(your_target PRIVATE aio-ghidra-triage)
```