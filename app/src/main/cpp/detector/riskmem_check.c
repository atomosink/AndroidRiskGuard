#include <string.h>
#include <stdio.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include "riskmem_check.h"
#include "my_syscall.h"

static const char* const shadowhook_marks[] = {
    "shadowhook-island",
    "shadowhook-enter",
    "shadowhook-hub-trampo",
    "shadowhook-hub-stack",
    "shadowhook-interceptor-glue-launcher",
};

static const char* const bytehook_marks[] = {
    "bytehook-plt-trampolines",
};

static int contains_mark(const char* name, const char* mark) {
    const volatile char* vm = mark;
    size_t mark_len = 0;
    while (*vm != '\0') { mark_len++; vm++; }
    if (mark_len == 0) return 0;
    for (const char* p = name; ; p++) {
        size_t i = 0;
        while (i < mark_len && p[i] != '\0' && p[i] == mark[i]) i++;
        if (i == mark_len) return 1;
        if (*p == '\0') return 0;
    }
}

static const char* match_frame(const char* pathname) {
    for (size_t i = 0; i < sizeof(shadowhook_marks) / sizeof(shadowhook_marks[0]); i++) {
        if (contains_mark(pathname, shadowhook_marks[i]) != 0) {
            return "ShadowHook";
        }
    }
    for (size_t i = 0; i < sizeof(bytehook_marks) / sizeof(bytehook_marks[0]); i++) {
        if (contains_mark(pathname, bytehook_marks[i]) != 0) {
            return "ByteHook";
        }
    }
    return NULL;
}

static char* find_newline(char* text) {
    while (*text != '\0') {
        if (*text == '\n') return text;
        text++;
    }
    return NULL;
}

static int check_maps_line(const char* line, char* buf_out, size_t buf_size) {
    char perm[5] = {0};
    char pathname[256] = {0};
    const char* p = line;
    while (*p != '\0' && *p != ' ' && *p != '\t') p++;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '\0') return 0;
    size_t i = 0;
    while (*p != '\0' && *p != ' ' && *p != '\t' && i < 4) {
        perm[i++] = *p++;
    }
    for (int f = 0; f < 3; f++) {
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\0') return 0;
        while (*p != '\0' && *p != ' ' && *p != '\t') p++;
    }
    while (*p == ' ' || *p == '\t') p++;
    i = 0;
    while (*p != '\0' && *p != ' ' && *p != '\t' && i < 255) {
        pathname[i++] = *p++;
    }
    if (perm[0] != 'r') return 0;
    const char* frame_name = match_frame(pathname);
    if (frame_name) {
        snprintf(buf_out, buf_size, "%s", frame_name);
        return 1;
    }
    return 0;
}

const char* check_hook_trampoline(char* buf_out, size_t buf_size) {
    if (!buf_out || buf_size == 0) return NULL;
    long fd = syscall_invoke(__NR_openat, AT_FDCWD, (long)"/proc/self/maps", O_RDONLY, 0, 0, 0);
    if (fd < 0) return NULL;
    char buf[4096];
    size_t buf_len = 0;
    long bytes;
    const char* result = NULL;
    while ((bytes = syscall_invoke(__NR_read, fd, (long)(buf + buf_len), sizeof(buf) - buf_len - 1, 0, 0, 0)) > 0) {
        buf_len += bytes;
        buf[buf_len] = '\0';
        char* line_start = buf;
        char* line_end;
        while ((line_end = find_newline(line_start)) != NULL) {
            *line_end = '\0';
            if (check_maps_line(line_start, buf_out, buf_size)) {
                result = buf_out;
                break;
            }
            line_start = line_end + 1;
        }
        if (result) break;
        if (line_start < buf + buf_len) {
            size_t remaining = buf + buf_len - line_start;
            memmove(buf, line_start, remaining);
            buf_len = remaining;
        } else {
            buf_len = 0;
        }
    }
    if (!result && buf_len > 0) {
        buf[buf_len] = '\0';
        if (check_maps_line(buf, buf_out, buf_size)) {
            result = buf_out;
        }
    }
    syscall_invoke(__NR_close, fd, 0, 0, 0, 0, 0);

    return result;
}