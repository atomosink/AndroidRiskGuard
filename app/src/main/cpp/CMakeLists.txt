cmake_minimum_required(VERSION 3.22.1)
project(AndroidRiskGuard C)

set(CMAKE_C_STANDARD 99)

set(ANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES ON)

set(INCLUDE_DIRS
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/external
    ${CMAKE_CURRENT_SOURCE_DIR}/detector
    ${CMAKE_CURRENT_SOURCE_DIR}/binder
    ${CMAKE_CURRENT_SOURCE_DIR}/crypto
)

add_library(
    riskdetector
    SHARED
    native-lib.c
    external/local_dlfcn.c
    external/my_syscall.c
    binder/binder.c
    binder/parcel.c
    binder/pkginfo.c
    crypto/sha256.c
    detector/seccomp_check.c
    detector/library_check.c
    detector/lsposed_check.c
    detector/inlinehook_check.c
    detector/plt_check.c
    detector/riskmem_check.c
)

target_compile_options(riskdetector PRIVATE
    "-fPIC"
    "-Os"
    "-flto"
    "-fdata-sections"
    "-ffunction-sections"
    "-fvisibility=hidden"
    "-fvisibility-inlines-hidden"
    "-Wno-builtin-declaration-mismatch"
)

target_include_directories(riskdetector PRIVATE ${INCLUDE_DIRS})

target_link_options(riskdetector PRIVATE
    "-flto"
    "-Wl,-z,now"
    "-Wl,-z,relro"
    "-Wl,-z,noexecstack"
    "-Wl,--gc-sections"
    "-Wl,--strip-all"
    "-Wl,--exclude-libs,ALL"
    "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/symbols.txt"
)

target_link_libraries(riskdetector PRIVATE
)