#include <fcntl.h>
#include <sys/prctl.h>
#include <linux/prctl.h>
#include <sys/syscall.h>
#include "my_syscall.h"
#include "seccomp_check.h"

static ssize_t read_file_by_syscall(const char* path, char* buf, size_t buf_size) {
    long fd = syscall_invoke(__NR_openat, AT_FDCWD, (long)path, O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) return -1;
    ssize_t total = 0;
    ssize_t bytes;
    while ((bytes = syscall_invoke(__NR_read, fd, (long)(buf + total), (long)(buf_size - total - 1), 0, 0, 0)) > 0) {
        total += bytes;
        if ((size_t)total >= buf_size - 1) break;
    }
    buf[total] = '\0';
    syscall_invoke(__NR_close, fd, 0, 0, 0, 0, 0);
    return total;
}

static long parse_status_field(const char* text, const char* key) {
    size_t key_len = 0;
    while (key[key_len] != '\0') key_len++;
    for (const char* p = text; ; p++) {
        const char* q = p;
        size_t i = 0;
        while (i < key_len && q[i] != '\0' && q[i] == key[i]) i++;
        if (i == key_len && (q[i] == '\t' || q[i] == ' ' || q[i] == '\n' || q[i] == '\0')) {
            const char* v = q + key_len;
            while (*v == ' ' || *v == '\t') v++;
            long value = 0;
            while (*v >= '0' && *v <= '9') {
                value = value * 10 + (long)(*v - '0');
                v++;
            }
            return value;
        }
        if (*p == '\0') break;
    }
    return 0;
}

int check_seccomp_filter(void) {
    char buf[4096];
    ssize_t len = read_file_by_syscall("/proc/self/status", buf, sizeof(buf));
    if (len < 0) return 0;
    long seccomp_val = parse_status_field(buf, "Seccomp:");
    long no_new_privs = parse_status_field(buf, "NoNewPrivs:");
    long no_new_privs_syscall = syscall_invoke(__NR_prctl, PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0, 0);
    long mode_syscall = syscall_invoke(__NR_prctl, PR_GET_SECCOMP, 0, 0, 0, 0, 0);
    if (seccomp_val == 2 && no_new_privs != no_new_privs_syscall) return 1;
    if (seccomp_val == 2 && no_new_privs == 1 && no_new_privs_syscall == 1) return 1;
    if (mode_syscall == 1) return 1;
    return 0;
}
