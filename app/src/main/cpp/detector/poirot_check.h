#ifndef POIROT_CHECK_H
#define POIROT_CHECK_H

#ifdef __cplusplus
extern "C" {
#endif

#define POIROT_HOOK_SHADOW   0x1
#define POIROT_HOOK_REDIRECT 0x2
#define POIROT_HOOK_HWPOINT  0x4

int check_poirot_hook(void);

#ifdef __cplusplus
}
#endif

#endif
