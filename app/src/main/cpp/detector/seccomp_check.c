#include <android/api-level.h>
#include <fcntl.h>
#include <linux/prctl.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include "my_syscall.h"
#include "seccomp_check.h"

/* Linux AArch64 kernel ABI layout for __NR_rt_sigaction (sigsetsize = 8) */
struct kernel_sigaction_aarch64 {
    uint64_t k_sa_handler;
    uint64_t sa_flags;
    uint64_t sa_restorer;
    uint64_t sa_mask;
};

static ssize_t read_file_by_syscall(const char *path, char *buf, size_t buf_size) {
    long fd = syscall_invoke(__NR_openat, AT_FDCWD, (long)path, O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) return -1;
    ssize_t total = 0;
    ssize_t bytes;
    while ((bytes = syscall_invoke(__NR_read, fd, (long)(buf + total), (long)(buf_size - (size_t)total - 1), 0, 0, 0)) > 0) {
        total += bytes;
        if ((size_t)total >= buf_size - 1) break;
    }
    buf[total] = '\0';
    syscall_invoke(__NR_close, fd, 0, 0, 0, 0, 0);
    return total;
}

static long parse_status_field(const char *text, const char *key) {
    size_t key_len = strlen(key);
    const char *p = text;
    while (*p != '\0') {
        if ((p == text || p[-1] == '\n') && strncmp(p, key, key_len) == 0) {
            const char *v = p + key_len;
            if (*v == ' ' || *v == '\t') {
                while (*v == ' ' || *v == '\t') ++v;
                if (*v < '0' || *v > '9') return -1;
                long value = 0;
                while (*v >= '0' && *v <= '9') {
                    value = value * 10 + (long)(*v - '0');
                    ++v;
                }
                return value;
            }
        }
        ++p;
    }
    return -1;
}

static unsigned long parse_hex_addr(const char **p) {
    unsigned long v = 0;
    while ((**p >= '0' && **p <= '9') || (**p >= 'a' && **p <= 'f') || (**p >= 'A' && **p <= 'F')) {
        v = (v << 4) | (unsigned long)(**p <= '9' ? **p - '0' : (**p | 0x20) - 'a' + 10);
        (*p)++;
    }
    return v;
}

static int is_trusted_sigsys_path(const char *path) {
    if (!path || path[0] == '\0') return 0;
    return strncmp(path, "/system/", 8) == 0 || strncmp(path, "/apex/com.android.runtime/", 26) == 0 || strncmp(path, "/apex/com.android.art/", 22) == 0;
}

/* Verify whether a non-default SIGSYS handler belongs to untrusted/anonymous code */
static int has_untrusted_sigsys_handler(void) {
    struct kernel_sigaction_aarch64 kact;
    memset(&kact, 0, sizeof(kact));
    long ret = syscall_invoke(__NR_rt_sigaction, SIGSYS, 0, (long)&kact, 8, 0, 0);
    if (ret != 0) return 0;

    /* SIG_DFL (0) or SIG_IGN (1) */
    if (kact.k_sa_handler == 0 || kact.k_sa_handler == 1) {
        return 0;
    }

    unsigned long handler_addr = (unsigned long)kact.k_sa_handler;
    long fd = syscall_invoke(__NR_openat, AT_FDCWD, (long)"/proc/self/maps", O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) return 0;

    char buf[4096];
    size_t buf_len = 0;
    int untrusted = 0;
    int matched = 0;
    long bytes;

    while ((bytes = syscall_invoke(__NR_read, fd, (long)(buf + buf_len), (long)(sizeof(buf) - buf_len - 1), 0, 0, 0)) > 0) {
        buf_len += (size_t)bytes;
        buf[buf_len] = '\0';
        char *line = buf;
        char *nl;
        while ((nl = strchr(line, '\n')) != NULL) {
            *nl = '\0';
            const char *p = line;
            unsigned long start = parse_hex_addr(&p);
            if (*p == '-') {
                ++p;
                unsigned long end = parse_hex_addr(&p);
                if (handler_addr >= start && handler_addr < end) {
                    matched = 1;
                    /* Skip perm, offset, dev, inode */
                    for (int col = 0; col < 4; ++col) {
                        while (*p == ' ' || *p == '\t') ++p;
                        while (*p != '\0' && *p != ' ' && *p != '\t') ++p;
                    }
                    while (*p == ' ' || *p == '\t') ++p;
                    if (!is_trusted_sigsys_path(p)) {
                        untrusted = 1;
                    }
                    break;
                }
            }
            line = nl + 1;
        }
        if (matched) break;
        size_t rem = (size_t)((buf + buf_len) - line);
        if (rem > 0 && line != buf) {
            memmove(buf, line, rem);
        }
        buf_len = (rem < sizeof(buf) - 1) ? rem : 0;
    }

    syscall_invoke(__NR_close, fd, 0, 0, 0, 0, 0);
    return untrusted;
}

int check_seccomp_filter(void) {
    char buf[4096];
    ssize_t len = read_file_by_syscall("/proc/self/status", buf, sizeof(buf));
    if (len < 0) return 0;

    long seccomp_val = parse_status_field(buf, "Seccomp:");
    long seccomp_filters = parse_status_field(buf, "Seccomp_filters:");
    long no_new_privs = parse_status_field(buf, "NoNewPrivs:");

    long no_new_privs_syscall = syscall_invoke(__NR_prctl, PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0, 0);
    long mode_syscall = syscall_invoke(__NR_prctl, PR_GET_SECCOMP, 0, 0, 0, 0, 0);

    /* 1. Detect /proc/self/status spoofing or prctl interception */
    if (no_new_privs >= 0 && no_new_privs_syscall >= 0 && no_new_privs != no_new_privs_syscall) {
        return 1;
    }
    if (seccomp_val >= 0 && mode_syscall >= 0 && seccomp_val != mode_syscall) {
        return 1;
    }

    /* 2. SECCOMP_MODE_STRICT is never used by normal Android apps */
    if (seccomp_val == 1 || mode_syscall == 1) {
        return 1;
    }

    /* 3. Android 7 (API < 26) Zygote did not install app Seccomp-BPF filters */
    int api_level = android_get_device_api_level();
    if (api_level > 0 && api_level < 26 && (seccomp_val == 2 || mode_syscall == 2)) {
        return 1;
    }

    /* 4. Linux 5.9+ (Android 12-16): stock Zygote app inherits 1 baseline filter */
    if (seccomp_filters > 1) {
        return 1;
    }

    /* 5. Detect custom SECCOMP_RET_TRAP SIGSYS handler outside system runtime/linker */
    if (has_untrusted_sigsys_handler()) {
        return 1;
    }

    return 0;
}
