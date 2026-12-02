# Tests
add_executable(test_core test_core.c)
target_link_libraries(test_core PRIVATE aio-core)
add_test(NAME test_core COMMAND test_core)

add_executable(test_elf_stub test_elf_stub.c)
target_link_libraries(test_elf_stub PRIVATE aio-elf-stub)
add_test(NAME test_elf_stub COMMAND test_elf_stub)

add_executable(test_shellcode test_shellcode.c)
target_link_libraries(test_shellcode PRIVATE aio-shellcode)
add_test(NAME test_shellcode COMMAND test_shellcode)

add_executable(test_heap test_heap.c)
target_link_libraries(test_heap PRIVATE aio-heap-viz)
add_test(NAME test_heap COMMAND test_heap)

add_executable(test_triage test_triage.c)
target_link_libraries(test_triage PRIVATE aio-triage)
add_test(NAME test_triage COMMAND test_triage)

add_executable(test_gui test_gui.c)
target_link_libraries(test_gui PRIVATE aio-gui)
add_test(NAME test_gui COMMAND test_gui)