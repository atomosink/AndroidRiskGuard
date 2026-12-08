#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <asm/unistd.h>
#include "library_check.h"
#include "my_syscall.h"

static uint32_t crc32_table[256];
static int crc32_inited = 0;

static uint32_t crc32_checksum(const uint8_t *data, size_t len) {
    if (!crc32_inited) {
        for (int i = 0; i < 256; i++) {
            unsigned int v = i;
            for (int j = 8; j > 0; j--) v = (v & 1) ? ((v >> 1) ^ 0x82F63B78) : (v >> 1);
            crc32_table[i] = v;
        }
        crc32_inited = 1;
    }
    uint32_t crc = 0xDEADBEEF;
    for (size_t i = 0; i < len; i++) {
        unsigned char b = data[i] ^ 0xA5;
        crc = ((crc >> 7) ^ crc32_table[(crc ^ b) & 0xFF]) ^ 0xA5A5A5A5;
    }
    return ~crc;
}

static int sub_contains(const char* text, const char* sub) {
    const volatile char* vs = sub;
    size_t sub_len = 0;
    while (*vs != '\0') { sub_len++; vs++; }
    if (sub_len == 0) return 0;
    for (const char* p = text; ; p++) {
        size_t i = 0;
        while (i < sub_len && p[i] != '\0' && p[i] == sub[i]) i++;
        if (i == sub_len) return 1;
        if (*p == '\0') return 0;
    }
}

static char* find_newline(char* text) {
    while (*text != '\0') {
        if (*text == '\n') return text;
        text++;
    }
    return NULL;
}

static const char* skip_spaces(const char* p) {
    while (*p == ' ' || *p == '\t') p++;
    return p;
}

static const char* skip_non_spaces(const char* p) {
    while (*p != '\0' && *p != ' ' && *p != '\t') p++;
    return p;
}

static unsigned long parse_hex(const char** p) {
    unsigned long v = 0;
    while ((**p >= '0' && **p <= '9') || (**p >= 'a' && **p <= 'f') || (**p >= 'A' && **p <= 'F')) {
        v = (v << 4) | (unsigned long)(**p <= '9' ? **p - '0' : (**p | 0x20) - 'a' + 10);
        (*p)++;
    }
    return v;
}

static int parse_maps_line(const char* line,
                           unsigned long* start_out,
                           unsigned long* end_out,
                           char* perm_out,
                           unsigned long* offset_out,
                           char* pathname_out, size_t pathname_size)
{
    const char* p = line;
    *start_out = parse_hex(&p);
    if (*p != '-') return 0;
    p++;
    *end_out = parse_hex(&p);
    p = skip_spaces(p);
    if (*p == '\0') return 0;
    size_t i = 0;
    while (*p != '\0' && *p != ' ' && *p != '\t' && i < 4) {
        perm_out[i++] = *p++;
    }
    perm_out[i] = '\0';
    p = skip_spaces(p);
    if (*p == '\0') return 0;
    *offset_out = parse_hex(&p);
    p = skip_spaces(p);
    if (*p == '\0') return 0;
    p = skip_non_spaces(p);
    p = skip_spaces(p);
    if (*p == '\0') return 0;
    p = skip_non_spaces(p);
    p = skip_spaces(p);
    if (*p == '\0') return 0;
    i = 0;
    while (*p != '\0' && *p != ' ' && *p != '\t' && i < pathname_size - 1) {
        pathname_out[i++] = *p++;
    }
    pathname_out[i] = '\0';
    return 1;
}

static int check_library_crc(const char* pathname, unsigned long map_start,
                             unsigned long map_end, unsigned long map_offset) {
    long lib_fd = syscall_invoke(__NR_openat, AT_FDCWD, (long)pathname, O_RDONLY, 0, 0, 0);
    if (lib_fd < 0) return -1;
    unsigned char ehdr[64];
    if (syscall_invoke(__NR_read, lib_fd, (long)ehdr, 64, 0, 0, 0) != 64) {
        syscall_invoke(__NR_close, lib_fd, 0, 0, 0, 0, 0);
        return -1;
    }
    uint64_t phoff64;
    uint16_t phentsize;
    uint16_t phnum;
    if (ehdr[4] == 2) {
        memcpy(&phoff64, ehdr + 32, 8);
        memcpy(&phentsize, ehdr + 54, 2);
        memcpy(&phnum, ehdr + 56, 2);
    } else {
        uint32_t phoff32;
        memcpy(&phoff32, ehdr + 28, 4);
        phoff64 = phoff32;
        memcpy(&phentsize, ehdr + 42, 2);
        memcpy(&phnum, ehdr + 44, 2);
    }
    uint32_t phoff = (uint32_t)phoff64;
    size_t phdr_table_size = (size_t)phentsize * phnum;
    unsigned char *phdr_table = (unsigned char *)malloc(phdr_table_size);
    if (!phdr_table) {
        syscall_invoke(__NR_close, lib_fd, 0, 0, 0, 0, 0);
        return -1;
    }
    if (syscall_invoke(__NR_lseek, lib_fd, phoff, SEEK_SET, 0, 0, 0) < 0) {
        free(phdr_table);
        syscall_invoke(__NR_close, lib_fd, 0, 0, 0, 0, 0);
        return -1;
    }
    if (syscall_invoke(__NR_read, lib_fd, (long)phdr_table, (long)phdr_table_size, 0, 0, 0)
        != (long)phdr_table_size)
    {
        free(phdr_table);
        syscall_invoke(__NR_close, lib_fd, 0, 0, 0, 0, 0);
        return -1;
    }
    size_t exec_size = 0;
    off_t exec_offset = 0;
    int is_elf64 = (ehdr[4] == 2);
    int phdr_found = 0;
    for (int j = 0; j < phnum; j++) {
        unsigned char *phdr = phdr_table + j * phentsize;
        uint32_t p_type;
        uint32_t p_flags;
        uint64_t p_filesz, p_offset;
        if (is_elf64) {
            p_type   = *((uint32_t*)(phdr + 0));
            p_flags  = *((uint32_t*)(phdr + 4));
            p_offset = *((uint64_t*)(phdr + 8));
            p_filesz = *((uint64_t*)(phdr + 32));
        } else {
            p_type   = *((uint32_t*)(phdr + 0));
            p_offset = *((uint32_t*)(phdr + 4));
            p_filesz = *((uint64_t*)(phdr + 16));
            p_flags  = *((uint32_t*)(phdr + 24));
        }
        if (p_type == 1 && (p_flags & 1) &&
            p_offset >= (uint64_t)map_offset &&
            p_offset < (uint64_t)(map_offset + map_end - map_start)) {
            exec_size = (size_t)p_filesz;
            exec_offset = (off_t)p_offset;
            phdr_found = 1;
            break;
        }
    }
    free(phdr_table);
    if (!phdr_found) {
        syscall_invoke(__NR_close, lib_fd, 0, 0, 0, 0, 0);
        return -1;
    }
    if (syscall_invoke(__NR_lseek, lib_fd, exec_offset, SEEK_SET, 0, 0, 0) < 0) {
        syscall_invoke(__NR_close, lib_fd, 0, 0, 0, 0, 0);
        return -1;
    }
    void *file_data = malloc(exec_size);
    if (!file_data) {
        syscall_invoke(__NR_close, lib_fd, 0, 0, 0, 0, 0);
        return -1;
    }
    long read_n = 0;
    size_t total_read = 0;
    while (total_read < exec_size) {
        read_n = syscall_invoke(__NR_read, lib_fd, (long)((char*)file_data + total_read),
                                (long)(exec_size - total_read), 0, 0, 0);
        if (read_n <= 0) {
            free(file_data);
            syscall_invoke(__NR_close, lib_fd, 0, 0, 0, 0, 0);
            return -1;
        }
        total_read += (size_t)read_n;
    }
    syscall_invoke(__NR_close, lib_fd, 0, 0, 0, 0, 0);
    unsigned long mem_addr = map_start + (exec_offset - map_offset);
    syscall_invoke(__NR_mprotect, (long)mem_addr, (long)exec_size, PROT_READ | PROT_EXEC, 0, 0, 0);
    uint32_t file_crc = crc32_checksum((const uint8_t *)file_data, exec_size);
    uint32_t mem_crc = crc32_checksum((const uint8_t *)mem_addr, exec_size);
    free(file_data);
    return (file_crc != mem_crc) ? 1 : 0;
}

int check_library_integrity(const char* lib_name) {
    if (!lib_name) return -1;

    long fd = syscall_invoke(__NR_openat, AT_FDCWD, (long)"/proc/self/maps", O_RDONLY, 0, 0, 0);
    if (fd < 0) return -1;

    char buf[4096];
    size_t buf_len = 0;
    long bytes;
    int result = -1;
    int done = 0;

    while ((bytes = syscall_invoke(__NR_read, fd, (long)(buf + buf_len),
                                   (long)(sizeof(buf) - buf_len - 1), 0, 0, 0)) > 0)
    {
        buf_len += bytes;
        buf[buf_len] = '\0';
        char* line_start = buf;
        char* line_end;
        while ((line_end = find_newline(line_start)) != NULL) {
            *line_end = '\0';
            unsigned long map_start = 0, map_end = 0;
            char perm[5] = {0};
            unsigned long map_offset = 0;
            char pathname[256] = {0};
            if (parse_maps_line(line_start, &map_start, &map_end, perm, &map_offset, pathname, sizeof(pathname))
                && sub_contains(pathname, lib_name) && sub_contains(perm, "x")) {
                result = check_library_crc(pathname, map_start, map_end, map_offset);
                done = 1;
                break;
            }
            line_start = line_end + 1;
        }
        if (done) break;
        if (line_start < buf + buf_len) {
            size_t remaining = buf + buf_len - line_start;
            memmove(buf, line_start, remaining);
            buf_len = remaining;
        } else {
            buf_len = 0;
        }
    }
    syscall_invoke(__NR_close, fd, 0, 0, 0, 0, 0);

    return result;
}
