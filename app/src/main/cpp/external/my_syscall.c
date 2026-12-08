#include "my_syscall.h"
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#if !defined(__aarch64__)
#error "my_syscall.c supports ARM64 (aarch64) only"
#endif

typedef long (*syscall_function)(long, long, long, long, long, long, long);

static pthread_mutex_t trampoline_lock = PTHREAD_MUTEX_INITIALIZER;
static volatile uint32_t *volatile xor_key = NULL;
static volatile syscall_function *volatile syscall_trampoline = NULL;
static size_t trampoline_page_size = 0;
static __thread int trampoline_state = 0; /* 0 idle, 1 switching, 2 executing plaintext */
static volatile int trampoline_plain_at_rest = 0;

static unsigned char shellcode_template[] = {
    0xE8, 0x03, 0x00, 0xAA,
    0xE0, 0x03, 0x01, 0xAA,
    0xE1, 0x03, 0x02, 0xAA,
    0xE2, 0x03, 0x03, 0xAA,
    0xE3, 0x03, 0x04, 0xAA,
    0xE4, 0x03, 0x05, 0xAA,
    0xE5, 0x03, 0x06, 0xAA,
    0x01, 0x00, 0x00, 0xD4,
    0xC0, 0x03, 0x5F, 0xD6,
};
#define CODE_SIZE (sizeof(shellcode_template))
#define CODE_WORDS (CODE_SIZE / sizeof(uint32_t))

static void secure_zero(void *ptr, size_t len) {
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) *p++ = 0;
}

static size_t get_runtime_page_size(void) {
    long ps = sysconf(_SC_PAGESIZE);
    return ps > 0 ? (size_t)ps : 4096;
}

static void xor_code(uint32_t *code, uint32_t key) {
    for (size_t i = 0; i < CODE_WORDS; i++) code[i] ^= key;
    __builtin___clear_cache((char *)code, (char *)code + CODE_SIZE);
}

/* Match the trampoline's raw kernel error convention on every fallback path. */
static long syscall_fallback(long number, long a1, long a2, long a3, long a4, long a5, long a6) {
    int saved_errno = errno;
    long ret = syscall(number, a1, a2, a3, a4, a5, a6);
    if (ret == -1) ret = -(long)errno;
    errno = saved_errno;
    return ret;
}

static void __attribute__((constructor)) init_syscall_trampoline(void) {
    size_t page_size = get_runtime_page_size();
    if (page_size < CODE_SIZE) return;

    void *mem = mmap(NULL, page_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) return;
    memcpy(mem, shellcode_template, CODE_SIZE);
    secure_zero(shellcode_template, sizeof(shellcode_template));

    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint32_t key = (uint32_t)((uint64_t)ts.tv_nsec ^ (uint64_t)ts.tv_sec ^ (uintptr_t)mem ^ 0x9E3779B9U);
    xor_code((uint32_t *)mem, key);

    uint32_t *key_box = malloc(sizeof(uint32_t));
    syscall_function *fn_box = malloc(sizeof(syscall_function));
    if (!key_box || !fn_box || mprotect(mem, page_size, PROT_READ) != 0) {
        if (key_box) secure_zero(key_box, sizeof(uint32_t));
        free(key_box);
        free(fn_box);
        secure_zero(mem, CODE_SIZE);
        munmap(mem, page_size);
        return;
    }
    *key_box = key;
    *fn_box = (syscall_function)mem;
    trampoline_page_size = page_size;
    xor_key = key_box;
    syscall_trampoline = fn_box;
}

long syscall_invoke(long number, long a1, long a2, long a3, long a4, long a5, long a6) {
    syscall_function function = syscall_trampoline ? *syscall_trampoline : NULL;

    if (trampoline_state == 2 && function) return function(number, a1, a2, a3, a4, a5, a6);
    if (trampoline_state != 0 || !function || !xor_key || trampoline_page_size == 0) {
        return syscall_fallback(number, a1, a2, a3, a4, a5, a6);
    }

    trampoline_state = 1;
    pthread_mutex_lock(&trampoline_lock);
    uint32_t key = *xor_key;
    uint32_t *code = (uint32_t *)function;
    size_t page_size = trampoline_page_size;
    long ret = -1;

    if (!trampoline_plain_at_rest) {
        if (mprotect((void *)function, page_size, PROT_READ | PROT_WRITE) != 0) goto fallback;
        xor_code(code, key);
        if (mprotect((void *)function, page_size, PROT_READ | PROT_EXEC) != 0) {
            xor_code(code, key);
            mprotect((void *)function, page_size, PROT_READ);
            goto fallback;
        }
    }
    trampoline_state = 2;
    ret = function(number, a1, a2, a3, a4, a5, a6);
    trampoline_state = 1;

    if (!trampoline_plain_at_rest) {
        if (mprotect((void *)function, page_size, PROT_READ | PROT_WRITE) == 0) {
            xor_code(code, key);
            mprotect((void *)function, page_size, PROT_READ);
        } else {
            trampoline_plain_at_rest = 1;
        }
    }
    trampoline_state = 0;
    pthread_mutex_unlock(&trampoline_lock);
    return ret;

fallback:
    trampoline_state = 0;
    pthread_mutex_unlock(&trampoline_lock);
    return syscall_fallback(number, a1, a2, a3, a4, a5, a6);
}
