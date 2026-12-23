cmake_minimum_required(VERSION 3.22.1)
project(anchor_mobile_ffi LANGUAGES C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# `jni/` sits four levels below the repository root.
set(ANCHOR_MOBILE_FFI_INCLUDE_DIR
    "${CMAKE_CURRENT_SOURCE_DIR}/../../../../crates/anchor-mobile-ffi/include"
    CACHE PATH "Path to anchor_mobile_ffi.h")

# Prebuilt Rust staticlib (`libanchor_mobile_ffi.a`, crate-type staticlib) linked into the JNI .so.
set(ANCHOR_MOBILE_FFI_STATICLIB "" CACHE FILEPATH "Prebuilt Rust staticlib libanchor_mobile_ffi.a for a single ABI")
set(ANCHOR_MOBILE_FFI_TARGET_DIR "" CACHE PATH "Cargo target directory containing <triple>/release/libanchor_mobile_ffi.a for multi-ABI builds")

if(NOT ANCHOR_MOBILE_FFI_STATICLIB)
    if(ANDROID_ABI STREQUAL "arm64-v8a")
        set(_anchor_triple "aarch64-linux-android")
    elseif(ANDROID_ABI STREQUAL "x86_64")
        set(_anchor_triple "x86_64-linux-android")
    else()
        set(_anchor_triple "")
    endif()
    if(_anchor_triple)
        if(ANCHOR_MOBILE_FFI_TARGET_DIR)
            set(ANCHOR_MOBILE_FFI_STATICLIB
                "${ANCHOR_MOBILE_FFI_TARGET_DIR}/${_anchor_triple}/release/libanchor_mobile_ffi.a")
        else()
            set(ANCHOR_MOBILE_FFI_STATICLIB
                "${CMAKE_CURRENT_SOURCE_DIR}/../../../../target/${_anchor_triple}/release/libanchor_mobile_ffi.a")
        endif()
    endif()
endif()

if(NOT EXISTS "${ANCHOR_MOBILE_FFI_STATICLIB}")
    message(FATAL_ERROR
        "Prebuilt Rust staticlib not found: '${ANCHOR_MOBILE_FFI_STATICLIB}'. "
        "Build crates/anchor-mobile-ffi (staticlib) for ${ANDROID_ABI} or pass "
        "-DANCHOR_MOBILE_FFI_STATICLIB=/path/to/libanchor_mobile_ffi.a")
endif()

add_library(anchor_mobile_ffi SHARED anchor_mobile_jni.c)
target_include_directories(anchor_mobile_ffi PRIVATE "${ANCHOR_MOBILE_FFI_INCLUDE_DIR}")
target_compile_options(anchor_mobile_ffi PRIVATE -std=c99 -Wall -Wextra -Werror)
# 16 KB page-size alignment (Android 15+/16 16 KB devices; Google Play 2027-02-01 requirement).
# Non-Debug builds also strip local symtab/DWARF sections while preserving JNI dynamic exports.
target_link_options(anchor_mobile_ffi PRIVATE
    -Wl,-z,max-page-size=16384
    -Wl,-z,common-page-size=16384
    -Wl,--gc-sections
    $<$<NOT:$<CONFIG:Debug>>:-Wl,--strip-all>)
target_link_libraries(anchor_mobile_ffi PRIVATE "${ANCHOR_MOBILE_FFI_STATICLIB}" log dl m)
