cmake_minimum_required(VERSION 3.16)
project(techBoot VERSION 0.2.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(TECHBOOT_BUILD_LINUX "Build the Qt windowed Linux frontend" ON)
if(TECHBOOT_BUILD_LINUX)
    find_package(Qt6 6.2 REQUIRED COMPONENTS Widgets)
    add_executable(techboot techboot.cpp)
    target_link_libraries(techboot PRIVATE Qt6::Widgets)
    target_compile_options(techboot PRIVATE -Wall -Wextra -Wpedantic)
    install(TARGETS techboot RUNTIME DESTINATION bin)
endif()

option(TECHBOOT_BUILD_UEFI "Build the native x86_64 UEFI application (GNU-EFI required)" OFF)
if(TECHBOOT_BUILD_UEFI)
    enable_language(C)
    find_path(GNU_EFI_INCLUDE_DIR efi.h PATH_SUFFIXES efi REQUIRED)
    find_library(GNU_EFI_LIBRARY efi REQUIRED)
    find_library(GNU_EFI_GNUEFI_LIBRARY gnuefi REQUIRED)
    find_file(GNU_EFI_CRT0 crt0-efi-x86_64.o
        PATHS /usr/lib /usr/lib64 /usr/lib/x86_64-linux-gnu /usr/lib/gnuefi
        REQUIRED)
    find_file(GNU_EFI_LINKER_SCRIPT elf_x86_64_efi.lds
        PATHS /usr/lib /usr/lib64 /usr/lib/x86_64-linux-gnu /usr/lib/gnuefi
        REQUIRED)
    find_program(TECHBOOT_LD NAMES ld REQUIRED)
    find_program(TECHBOOT_OBJCOPY NAMES objcopy llvm-objcopy REQUIRED)

    set(UEFI_OBJECT ${CMAKE_CURRENT_BINARY_DIR}/techboot_uefi.o)
    set(UEFI_ELF ${CMAKE_CURRENT_BINARY_DIR}/techboot_uefi.so)
    set(UEFI_IMAGE ${CMAKE_CURRENT_BINARY_DIR}/techBoot.efi)

    add_custom_command(
        OUTPUT ${UEFI_IMAGE}
        COMMAND ${CMAKE_C_COMPILER}
            -I${GNU_EFI_INCLUDE_DIR} -I${GNU_EFI_INCLUDE_DIR}/x86_64
            -fpic -fshort-wchar -mno-red-zone -fno-stack-protector
            -fno-strict-aliasing -DEFI_FUNCTION_WRAPPER
            -Wall -Wextra -Wno-unused-parameter
            -c ${CMAKE_CURRENT_SOURCE_DIR}/uefi/techboot_uefi.c -o ${UEFI_OBJECT}
        COMMAND ${TECHBOOT_LD} -nostdlib -znocombreloc
            -T ${GNU_EFI_LINKER_SCRIPT} -shared -Bsymbolic
            ${GNU_EFI_CRT0} ${UEFI_OBJECT}
            -L${CMAKE_CURRENT_BINARY_DIR} ${GNU_EFI_LIBRARY} ${GNU_EFI_GNUEFI_LIBRARY} -o ${UEFI_ELF}
        COMMAND ${TECHBOOT_OBJCOPY}
            -j .text -j .sdata -j .data -j .dynamic -j .dynsym
            -j .rel -j .rela -j .reloc
            --target=efi-app-x86_64 ${UEFI_ELF} ${UEFI_IMAGE}
        DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/uefi/techboot_uefi.c
        VERBATIM
        COMMENT "Building native x86_64 UEFI application techBoot.efi"
    )
    add_custom_target(techboot_uefi ALL DEPENDS ${UEFI_IMAGE})
    install(FILES ${UEFI_IMAGE} DESTINATION share/techBoot/EFI/BOOT
        RENAME BOOTX64.EFI)
endif()

if(NOT TECHBOOT_BUILD_LINUX AND NOT TECHBOOT_BUILD_UEFI)
    message(FATAL_ERROR "Enable at least one techBoot frontend.")
endif()
