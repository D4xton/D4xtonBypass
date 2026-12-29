cmake_minimum_required(VERSION 3.22.1)
project(d4xton C)

set(FRIDA_DEVKIT_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../../../third_party/frida/android-arm64" CACHE PATH "Frida core devkit directory")

if(NOT EXISTS "${FRIDA_DEVKIT_DIR}/frida-core.h" OR NOT EXISTS "${FRIDA_DEVKIT_DIR}/libfrida-core.a")
    message(FATAL_ERROR "Frida core devkit 17.32.1 was not found in ${FRIDA_DEVKIT_DIR}.")
endif()

add_library(d4xton SHARED d4xton_jni.c)

target_include_directories(d4xton PRIVATE "${FRIDA_DEVKIT_DIR}")

target_compile_options(d4xton PRIVATE
        -O2
        -fvisibility=hidden
        -ffunction-sections
        -fdata-sections
        -Wall
        -Wextra
        -Wno-unused-parameter
)

target_link_libraries(d4xton PRIVATE
        "${FRIDA_DEVKIT_DIR}/libfrida-core.a"
        log
        dl
        m
        atomic
)

# Keep Frida/GLib symbols private so they cannot clash with a game's libraries.
target_link_options(d4xton PRIVATE
        -Wl,--gc-sections
        -Wl,--exclude-libs,ALL
        -Wl,-z,relro
        -Wl,-z,noexecstack
        -Wl,-z,max-page-size=16384
)
