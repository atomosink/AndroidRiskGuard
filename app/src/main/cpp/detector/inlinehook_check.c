#include <string.h>
#include <dlfcn.h>
#include <link.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/syscall.h>
#include "local_dlfcn.h"
#include "my_syscall.h"
#include "inlinehook_check.h"

#define CMP_SIZE 16

#define MAX_PATH 256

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
    if (!name) {
        return 0;
    }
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
    if (!handle) {
        return -1;
    }
    void *dl_handle = dlopen(path, RTLD_NOW);
    if (!dl_handle) {
        local_dlclose(handle);
        return -1;
    }
    int hooked = 0;
    for (size_t i = 0; i < sizeof(symbols) / sizeof(symbols[0]); ++i) {
        off_t offset = local_dlsym(handle, symbols[i]);
        if (offset == -1) continue;
        void *sym = dlsym(dl_handle, symbols[i]);
        if (!sym) continue;
        char file_bytes[CMP_SIZE] = {0};
        if (read_file_by_syscall(path, offset, file_bytes, CMP_SIZE) != CMP_SIZE) continue;
        if (memcmp(file_bytes, sym, CMP_SIZE) != 0) {
            hooked = 1;
            break;
        }
    }
    dlclose(dl_handle);
    local_dlclose(handle);
    return hooked;
}