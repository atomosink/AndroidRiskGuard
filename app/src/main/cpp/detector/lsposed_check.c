#include <stdio.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include "lsposed_check.h"

int check_lsposed(void) {
    DIR *dir = opendir("/proc/self/task");
    if (!dir) return 0;
    struct dirent *entry;
    char path[256];
    char *buf = malloc(4096);
    if (!buf) {
        closedir(dir);
        return 0;
    }
    int found = 0;
    while ((entry = readdir(dir))) {
        if (entry->d_name[0] < '0' || entry->d_name[0] > '9') continue;
        snprintf(path, sizeof(path), "/proc/self/task/%s/maps", entry->d_name);
        int fd = open(path, O_RDONLY);
        if (fd < 0) continue;
        ssize_t bytes_read;
        size_t buf_pos = 0;
        while ((bytes_read = read(fd, buf + buf_pos, 8192 - buf_pos - 1)) > 0) {
            buf[buf_pos + bytes_read] = '\0';
            char *line = buf;
            char *next_line;
            while ((next_line = strchr(line, '\n'))) {
                *next_line = '\0';
                if (strstr(line, "/dev/zero (deleted)")) {
                    found = 1;
                    close(fd);
                    free(buf);
                    closedir(dir);
                    return found;
                }
                line = next_line + 1;
            }
            buf_pos = strlen(line);
            memmove(buf, line, buf_pos + 1);
        }
        close(fd);
    }
    free(buf);
    closedir(dir);
    return found;
}
