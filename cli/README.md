# CLI Tool

Unified command-line interface: `aio`

## Commands

```bash
aio <command> [options]

Commands:
  elf-stub    Generate freestanding ELF stub
  triage      Run Ghidra headless triage
  heap        Analyze heap (glibc/jemalloc/slab)
  shellcode   Encode, decode, generate shellcode
  gui         Start web-based GUI

Global options:
  -h, --help     Show help
  -v, --version  Show version
```

## Build

```bash
cmake -B build -DAIO_BUILD_CLI=ON
cmake --build build
```

## Install

```bash
cmake --install build --prefix /usr/local
# Installs to /usr/local/aio/bin/aio
```

## Usage Examples

```bash
# ELF Stub
aio elf-stub --arch x86_64 --output stub.elf
aio elf-stub --arch aarch64 --output stub.elf --inspect

# Ghidra Triage
aio triage --binary /path/to/binary --output .
aio triage -b /bin/ls -g /opt/ghidra --json report.json

# Heap
aio heap --pid 1234 --allocator glibc --format json --pretty
aio heap --core core.dump --allocator glibc -o report.json
aio heap --vmcore /var/crash/vmcore --vmlinux /boot/vmlinux --allocator slab

# Shellcode
aio shellcode --generate --template execve --arch x86_64 -o sc.bin
aio shellcode --encode --encoder xor --key 0 --bad-bytes 00,0a,0d -i sc.bin -o enc.bin
aio shellcode --polymorphic --bad-bytes 00,0a,0d -i sc.bin -o poly.bin
aio shellcode --decoder-stub --arch x86_64 --encoder xor --key 0x42 -o decoder.bin

# GUI
aio gui --port 8080 --bind 0.0.0.0
aio gui --no-browser --verbose
```