#include "kernel_su_check.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

static const char *kSelinuxContextPath = "/sys/fs/selinux/context";
static const char *kInvalidControl = "u:r:riskdetector_nonexistent_control:s0";
static const char *kStockControl = "u:object_r:system_data_file:s0";
static const char *kKsuContext = "u:r:ksu:s0";
static const char *kKsuFileContext = "u:object_r:ksu_file:s0";

static int write_selinux_context(const char *context) {
    int fd = open(kSelinuxContextPath, O_RDWR | O_CLOEXEC);
    if (fd < 0) return errno;
    size_t length = strlen(context) + 1;
    ssize_t written;
    do {
        written = write(fd, context, length);
    } while (written < 0 && errno == EINTR);
    int error = written >= 0 ? 0 : errno;
    close(fd);
    return error;
}

int check_kernel_su_selinux(void) {
    int invalid = write_selinux_context(kInvalidControl);
    int stock = write_selinux_context(kStockControl);
    if (invalid != EINVAL || stock != 0) return -1;
    int ksu = write_selinux_context(kKsuContext);
    int ksu_file = write_selinux_context(kKsuFileContext);
    if (ksu == 0 || ksu_file == 0) return 1;
    if (ksu == EINVAL && ksu_file == EINVAL) return 0;
    return -1;
}