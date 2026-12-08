#include <asm/unistd.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include "library_check.h"
#include "my_syscall.h"

static uint32_t crc32_table[256];
static pthread_once_t crc32_once = PTHREAD_ONCE_INIT;

static void init_crc32_table(void) {
    for (int i = 0; i < 256; i++) {
        unsigned int v = (unsigned int)i;
        for (int j = 8; j > 0; j--) {
            v = (v & 1U) ? ((v >> 1) ^ 0x82F63B78U) : (v >> 1);
        }
        crc32_table[i] = v;
    }
}

static uint32_t crc32_checksum(const uint8_t *data, size_t len) {
    pthread_once(&crc32_once, init_crc32_table);
    uint32_t crc = 0xDEADBEEFU;
    for (size_t i = 0; i < len; i++) {
        unsigned char b = (unsigned char)(data[i] ^ 0xA5U);
        crc = ((crc >> 7) ^ crc32_table[(crc ^ b) & 0xFFU]) ^ 0xA5A5A5A5U;
    }
    return ~crc;
}

static int match_lib_basename(const char *pathname, const char *lib_name) {
    size_t path_len = strlen(pathname);
    size_t lib_len = strlen(lib_name);
    if (lib_len == 0 || path_len < lib_len) return 0;
    if (memcmp(pathname + path_len - lib_len, lib_name, lib_len) != 0) return 0;
    if (path_len == lib_len) return 1;
    return pathname[path_len - lib_len - 1] == '/';
}

static char *find_newline(char *text) {
    while (*text != '\0') {
        if (*text == '\n') return text;
        text++;
    }
    return NULL;
}

static const char *skip_spaces(const char *p) {
    while (*p == ' ' || *p == '\t') p++;
    return p;
}

static const char *skip_non_spaces(const char *p) {
    while (*p != '\0' && *p != ' ' && *p != '\t') p++;
    return p;
}

static unsigned long parse_hex(const char **p) {
    unsigned long v = 0;
    while ((**p >= '0' && **p <= '9') || (**p >= 'a' && **p <= 'f') || (**p >= 'A' && **p <= 'F')) {
        v = (v << 4) | (unsigned long)(**p <= '9' ? **p - '0' : (**p | 0x20) - 'a' + 10);
        (*p)++;
    }
    return v;
}

static int parse_maps_line(const char *line, unsigned long *start_out, unsigned long *end_out, char *perm_out, unsigned long *offset_out, char *pathname_out, size_t pathname_size) {
    const char *p = line;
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

static int read_fully(long fd, void *buffer, size_t size) {
    size_t total = 0;
    while (total < size) {
        long n = syscall_invoke(__NR_read, fd, (long)((char *)buffer + total), (long)(size - total), 0, 0, 0);
        if (n == -EINTR) continue;
        if (n <= 0 || (size_t)n > size - total) return -1;
        total += (size_t)n;
    }
    return 0;
}

static int compare_library_range(long fd, const char *perm, unsigned long map_start, unsigned long map_end, unsigned long map_offset, uint64_t exec_offset, size_t exec_size) {
    if (exec_offset > INT64_MAX || syscall_invoke(__NR_lseek, fd, (long)exec_offset, SEEK_SET, 0, 0, 0) < 0) return -1;
    void *file_data = malloc(exec_size);
    if (!file_data) return -1;
    if (read_fully(fd, file_data, exec_size) != 0) {
        free(file_data);
        return -1;
    }

    unsigned long mem_addr = map_start + (unsigned long)(exec_offset - (uint64_t)map_offset);
    if (mem_addr < map_start || mem_addr >= map_end || exec_size > (size_t)(map_end - mem_addr)) {
        free(file_data);
        return -1;
    }

    int original_prot = (perm[0] == 'r' ? PROT_READ : 0) |
                        (perm[1] == 'w' ? PROT_WRITE : 0) |
                        (perm[2] == 'x' ? PROT_EXEC : 0);
    unsigned long aligned_start = 0;
    unsigned long aligned_size = 0;
    if (!(original_prot & PROT_READ)) {
        long page_size = sysconf(_SC_PAGESIZE);
        if (page_size <= 0) page_size = 4096;
        unsigned long page_mask = (unsigned long)page_size - 1;
        aligned_start = mem_addr & ~page_mask;
        unsigned long last_page = (mem_addr + exec_size - 1) & ~page_mask;
        aligned_size = (last_page - aligned_start) + (unsigned long)page_size;
        if (aligned_size > map_end - aligned_start || syscall_invoke(__NR_mprotect, (long)aligned_start, (long)aligned_size, original_prot | PROT_READ, 0, 0, 0) != 0) {
            free(file_data);
            return -1;
        }
    }

    uint32_t file_crc = crc32_checksum((const uint8_t *)file_data, exec_size);
    uint32_t mem_crc = crc32_checksum((const uint8_t *)mem_addr, exec_size);
    int result = file_crc != mem_crc ? 1 : 0;
    if (aligned_size != 0 && syscall_invoke(__NR_mprotect, (long)aligned_start, (long)aligned_size, original_prot, 0, 0, 0) != 0) result = -1;
    free(file_data);
    return result;
}

/* 2 means this mapping contains no file-backed bytes of an executable PT_LOAD. */
static int check_library_crc(const char *pathname, const char *perm, unsigned long map_start, unsigned long map_end, unsigned long map_offset) {
    if (map_end <= map_start) return -1;

    long lib_fd = syscall_invoke(__NR_openat, AT_FDCWD, (long)pathname, O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (lib_fd < 0) return -1;

    unsigned char ehdr[64];
    if (read_fully(lib_fd, ehdr, sizeof(ehdr)) != 0) {
        syscall_invoke(__NR_close, lib_fd, 0, 0, 0, 0, 0);
        return -1;
    }
    if (memcmp(ehdr, ELFMAG, SELFMAG) != 0 || (ehdr[4] != ELFCLASS64 && ehdr[4] != ELFCLASS32)) {
        syscall_invoke(__NR_close, lib_fd, 0, 0, 0, 0, 0);
        return -1;
    }

    int is_elf64 = (ehdr[4] == ELFCLASS64);
    uint64_t phoff64 = 0;
    uint16_t phentsize = 0;
    uint16_t phnum = 0;
    if (is_elf64) {
        memcpy(&phoff64, ehdr + 32, 8);
        memcpy(&phentsize, ehdr + 54, 2);
        memcpy(&phnum, ehdr + 56, 2);
        if (phentsize < 56 || phnum == 0) {
            syscall_invoke(__NR_close, lib_fd, 0, 0, 0, 0, 0);
            return -1;
        }
    } else {
        uint32_t phoff32 = 0;
        memcpy(&phoff32, ehdr + 28, 4);
        phoff64 = phoff32;
        memcpy(&phentsize, ehdr + 42, 2);
        memcpy(&phnum, ehdr + 44, 2);
        if (phentsize < 32 || phnum == 0) {
            syscall_invoke(__NR_close, lib_fd, 0, 0, 0, 0, 0);
            return -1;
        }
    }

    size_t phdr_table_size = (size_t)phentsize * (size_t)phnum;
    unsigned char *phdr_table = (unsigned char *)malloc(phdr_table_size);
    if (!phdr_table) {
        syscall_invoke(__NR_close, lib_fd, 0, 0, 0, 0, 0);
        return -1;
    }
    if (phoff64 > INT64_MAX || syscall_invoke(__NR_lseek, lib_fd, (long)phoff64, SEEK_SET, 0, 0, 0) < 0 || read_fully(lib_fd, phdr_table, phdr_table_size) != 0) {
        free(phdr_table);
        syscall_invoke(__NR_close, lib_fd, 0, 0, 0, 0, 0);
        return -1;
    }

    int result = 2;
    uint64_t map_len = (uint64_t)(map_end - map_start);
    if ((uint64_t)map_offset > UINT64_MAX - map_len) {
        free(phdr_table);
        syscall_invoke(__NR_close, lib_fd, 0, 0, 0, 0, 0);
        return -1;
    }
    uint64_t map_limit = (uint64_t)map_offset + map_len;

    for (uint16_t j = 0; j < phnum; j++) {
        const unsigned char *phdr = phdr_table + (size_t)j * phentsize;
        uint32_t p_type = 0;
        uint32_t p_flags = 0;
        uint64_t p_offset = 0;
        uint64_t p_filesz = 0;
        if (is_elf64) {
            memcpy(&p_type, phdr + 0, 4);
            memcpy(&p_flags, phdr + 4, 4);
            memcpy(&p_offset, phdr + 8, 8);
            memcpy(&p_filesz, phdr + 32, 8);
        } else {
            uint32_t off32 = 0;
            uint32_t filesz32 = 0;
            memcpy(&p_type, phdr + 0, 4);
            memcpy(&off32, phdr + 4, 4);
            memcpy(&filesz32, phdr + 16, 4);
            memcpy(&p_flags, phdr + 24, 4);
            p_offset = off32;
            p_filesz = filesz32;
        }

        if (p_type != PT_LOAD || !(p_flags & PF_X) || p_filesz == 0) continue;
        if (p_offset > UINT64_MAX - p_filesz) {
            result = -1;
            break;
        }
        uint64_t segment_limit = p_offset + p_filesz;
        uint64_t exec_offset = p_offset > (uint64_t)map_offset ? p_offset : (uint64_t)map_offset;
        uint64_t exec_limit = segment_limit < map_limit ? segment_limit : map_limit;
        if (exec_offset >= exec_limit) continue;
        result = compare_library_range(lib_fd, perm, map_start, map_end, map_offset, exec_offset, (size_t)(exec_limit - exec_offset));
        if (result != 0) break;
    }
    free(phdr_table);
    syscall_invoke(__NR_close, lib_fd, 0, 0, 0, 0, 0);
    return result;
}

static int inspect_library_mapping(const char *line, const char *lib_name, int *checked, int *failed) {
    unsigned long map_start = 0, map_end = 0, map_offset = 0;
    char perm[5] = {0};
    char pathname[256] = {0};
    if (!parse_maps_line(line, &map_start, &map_end, perm, &map_offset, pathname, sizeof(pathname)) || strchr(perm, 'x') == NULL || !match_lib_basename(pathname, lib_name)) return 0;
    int result = check_library_crc(pathname, perm, map_start, map_end, map_offset);
    if (result == 0) *checked = 1;
    if (result < 0) *failed = 1;
    return result == 1;
}

int check_library_integrity(const char *lib_name) {
    if (!lib_name || lib_name[0] == '\0') return -1;

    long fd = syscall_invoke(__NR_openat, AT_FDCWD, (long)"/proc/self/maps", O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (fd < 0) return -1;

    char buf[4096];
    size_t buf_len = 0;
    long bytes;
    int result = -1;
    int checked = 0;
    int failed = 0;
    int done = 0;
    int discard_line = 0;

    for (;;) {
        bytes = syscall_invoke(__NR_read, fd, (long)(buf + buf_len), (long)(sizeof(buf) - buf_len - 1), 0, 0, 0);
        if (bytes == -EINTR) continue;
        if (bytes <= 0) {
            if (bytes < 0) failed = 1;
            break;
        }
        buf_len += (size_t)bytes;
        buf[buf_len] = '\0';
        char *line_start = buf;
        char *line_end;
        while ((line_end = find_newline(line_start)) != NULL) {
            *line_end = '\0';
            if (!discard_line && inspect_library_mapping(line_start, lib_name, &checked, &failed)) {
                result = 1;
                done = 1;
                break;
            }
            discard_line = 0;
            line_start = line_end + 1;
        }
        if (done) break;
        if (line_start < buf + buf_len) {
            size_t remaining = (size_t)((buf + buf_len) - line_start);
            if (remaining >= sizeof(buf) - 1) {
                buf_len = 0;
                discard_line = 1;
            } else {
                memmove(buf, line_start, remaining);
                buf_len = remaining;
            }
        } else {
            buf_len = 0;
        }
    }

    if (!done && !discard_line && buf_len > 0) {
        buf[buf_len] = '\0';
        if (inspect_library_mapping(buf, lib_name, &checked, &failed)) result = 1;
    }

    syscall_invoke(__NR_close, fd, 0, 0, 0, 0, 0);
    return result == 1 ? 1 : (checked && !failed ? 0 : -1);
}
