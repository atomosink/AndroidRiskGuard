cmake_minimum_required(VERSION 3.22.1)
project(AndroidRiskGuard C ASM)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

set(ANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES ON)

set(INCLUDE_DIRS
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/external
    ${CMAKE_CURRENT_SOURCE_DIR}/external/poirot
    ${CMAKE_CURRENT_SOURCE_DIR}/external/poirot/include
    ${CMAKE_CURRENT_SOURCE_DIR}/detector
)

add_library(
    riskdetector
    SHARED
    native-lib.c
    external/local_dlfcn.c
    external/my_syscall.c
    detector/seccomp_check.c
    detector/library_check.c
    detector/inlinehook_check.c
    detector/plt_check.c
    detector/riskmem_check.c
    detector/dbi_check.c
    detector/poirot_check.c
    detector/kernel_su_check.c
    external/poirot/src/core/detector.c
    external/poirot/src/core/evidence.c
    external/poirot/src/core/hook.c
    external/poirot/src/core/hook.S
    external/poirot/src/core/report.c
    external/poirot/src/core/hwpoint/hwpoint.c
    external/poirot/src/core/hwpoint/probe.S
    external/poirot/src/core/redirect/redirect.c
    external/poirot/src/core/redirect/probes/fault.c
    external/poirot/src/core/redirect/probes/ghost.c
    external/poirot/src/core/redirect/probes/signal.c
    external/poirot/src/core/shadow/shadow.c
    external/poirot/src/core/shadow/probes/fork.c
    external/poirot/src/core/shadow/probes/parallel.c
    external/poirot/src/core/shadow/probes/protect.c
    external/poirot/src/core/shadow/probes/selfread.c
    external/poirot/src/core/shadow/probes/timing.c
    external/poirot/src/utils/memory.c
    external/poirot/src/utils/signal.c
    external/poirot/src/utils/thread.c
    external/poirot/src/utils/time.c
    external/poirot/src/utils/timeout.c
)

target_compile_options(riskdetector PRIVATE
    "-fPIC"
    "-Os"
    "-fdata-sections"
    "-ffunction-sections"
    "-fvisibility=hidden"
    $<$<COMPILE_LANGUAGE:C>:-flto>
    $<$<COMPILE_LANGUAGE:C>:-fvisibility-inlines-hidden>
    $<$<COMPILE_LANGUAGE:C>:-Wno-builtin-declaration-mismatch>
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
