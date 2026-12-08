#ifndef RISKMEM_CHECK_H
#define RISKMEM_CHECK_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

const char* check_hook_trampoline(char* buf_out, size_t buf_size);

#ifdef __cplusplus
}
#endif

#endif