#include <string.h>
#include <errno.h>
#include <stdint.h>
#include <dlfcn.h>
#include <link.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/syscall.h>
#include "local_dlfcn.h"
#include "my_syscall.h"
#include "inlinehook_check.h"

#define CMP_SIZE 16

#define MAX_PATH 256

struct symbol_page {
    uintptr_t address;
    int prot;
    int found;
    int changed;
};

static uintptr_t parse_hex_address(const char **p) {
    uintptr_t value = 0;
    while ((**p >= '0' && **p <= '9') || (**p >= 'a' && **p <= 'f') || (**p >= 'A' && **p <= 'F')) {
        value = (value << 4) | (uintptr_t)(**p <= '9' ? **p - '0' : (**p | 0x20) - 'a' + 10);
        ++*p;
    }
    return value;
}

static void inspect_page_permissions(const char *line, struct symbol_page *pages, size_t count) {
    const char *p = line;
    uintptr_t start = parse_hex_address(&p);
    if (*p++ != '-') return;
    uintptr_t end = parse_hex_address(&p);
    while (*p == ' ' || *p == '\t') ++p;
    if (strlen(p) < 4 || end <= start) return;
    int prot = (p[0] == 'r' ? PROT_READ : 0) |
               (p[1] == 'w' ? PROT_WRITE : 0) |
               (p[2] == 'x' ? PROT_EXEC : 0);
    for (size_t i = 0; i < count; ++i) {
        if (pages[i].address >= start && pages[i].address < end) {
            pages[i].prot = prot;
            pages[i].found = 1;
        }
    }
}

static int get_page_permissions(struct symbol_page *pages, size_t count) {
    long fd = syscall_invoke(__NR_openat, AT_FDCWD, (long)"/proc/self/maps", O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) return -1;
    char buf[4096];
    char prefix[64];
    size_t prefix_len = 0;
    for (;;) {
        long n = syscall_invoke(__NR_read, fd, (long)buf, sizeof(buf), 0, 0, 0);
        if (n == -EINTR) continue;
        if (n <= 0) break;
        for (long i = 0; i < n; ++i) {
            if (buf[i] == '\n') {
                prefix[prefix_len] = '\0';
                inspect_page_permissions(prefix, pages, count);
                prefix_len = 0;
            } else if (prefix_len < sizeof(prefix) - 1) {
                prefix[prefix_len++] = buf[i];
            }
        }
    }
    if (prefix_len > 0) {
        prefix[prefix_len] = '\0';
        inspect_page_permissions(prefix, pages, count);
    }
    syscall_invoke(__NR_close, fd, 0, 0, 0, 0, 0);
    for (size_t i = 0; i < count; ++i) {
        if (!pages[i].found) return -1;
    }
    return 0;
}

static int read_symbol_bytes(const void *symbol, char bytes[CMP_SIZE]) {
    long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) page_size = 4096;
    uintptr_t address = (uintptr_t)symbol;
    if (address > UINTPTR_MAX - (CMP_SIZE - 1)) return -1;
    uintptr_t mask = (uintptr_t)page_size - 1;
    struct symbol_page pages[2] = {{0}};
    pages[0].address = address & ~mask;
    pages[1].address = (address + CMP_SIZE - 1) & ~mask;
    size_t count = pages[0].address == pages[1].address ? 1 : 2;
    if (get_page_permissions(pages, count) != 0) return -1;

    int result = -1;
    for (size_t i = 0; i < count; ++i) {
        if (!(pages[i].prot & PROT_READ)) {
            if (syscall_invoke(__NR_mprotect, (long)pages[i].address, page_size, pages[i].prot | PROT_READ, 0, 0, 0) != 0) goto restore;
            pages[i].changed = 1;
        }
    }
    memcpy(bytes, symbol, CMP_SIZE);
    result = 0;

restore:
    for (size_t i = count; i > 0; --i) {
        struct symbol_page *page = &pages[i - 1];
        if (page->changed && syscall_invoke(__NR_mprotect, (long)page->address, page_size, page->prot, 0, 0, 0) != 0) result = -1;
    }
    return result;
}

static ssize_t read_file_by_syscall(const char* path, off_t offset, char* buf, size_t size) {
    long fd = syscall_invoke(__NR_openat, AT_FDCWD, (long)path, O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) return -1;
    if (syscall_invoke(__NR_lseek, fd, (long)offset, SEEK_SET, 0, 0, 0) < 0) {
        syscall_invoke(__NR_close, fd, 0, 0, 0, 0, 0);
        return -1;
    }
    long n = syscall_invoke(__NR_read, fd, (long)buf, (long)size, 0, 0, 0);
    syscall_invoke(__NR_close, fd, 0, 0, 0, 0, 0);
    return n;
}

static int find_libc_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void) size;
    const char *name = info->dlpi_name;
    if (!name) return 0;
    size_t len = strlen(name);
    if (len >= 7 && memcmp(name + len - 7, "libc.so", 7) == 0) {
        strncpy((char *)data, name, MAX_PATH - 1);
        ((char *)data)[MAX_PATH - 1] = '\0';
        return 1;
    }
    return 0;
}

int check_inline_hook(void) {
    static const char *symbols[] = {
        "open", "openat", "dup2", "fcntl", "fstatat", "readlinkat",
        "stat", "lstat", "access", "read", "close", "ioctl",
    };
    char path[MAX_PATH] = {0};
    dl_iterate_phdr(find_libc_cb, path);
    if (path[0] == '\0') {
#ifdef __LP64__
        strcpy(path, "/apex/com.android.runtime/lib64/bionic/libc.so");
#else
        strcpy(path, "/apex/com.android.runtime/lib/bionic/libc.so");
#endif
    }
    struct local_dlfcn_handle *handle = local_dlopen(path);
    if (!handle) return -1;
    void *dl_handle = dlopen(path, RTLD_NOW);
    if (!dl_handle) {
        local_dlclose(handle);
        return -1;
    }
    int hooked = 0;
    int checked = 0;
    int failed = 0;
    for (size_t i = 0; i < sizeof(symbols) / sizeof(symbols[0]); ++i) {
        off_t offset = local_dlsym(handle, symbols[i]);
        if (offset == -1) continue;
        void *sym = dlsym(dl_handle, symbols[i]);
        if (!sym) continue;
        char file_bytes[CMP_SIZE] = {0};
        if (read_file_by_syscall(path, offset, file_bytes, CMP_SIZE) != CMP_SIZE) {
            failed = 1;
            continue;
        }
        char memory_bytes[CMP_SIZE];
        if (read_symbol_bytes(sym, memory_bytes) != 0) {
            failed = 1;
            continue;
        }
        checked = 1;
        if (memcmp(file_bytes, memory_bytes, CMP_SIZE) != 0) {
            hooked = 1;
            break;
        }
    }
    dlclose(dl_handle);
    local_dlclose(handle);
    return hooked ? 1 : (checked && !failed ? 0 : -1);
}
