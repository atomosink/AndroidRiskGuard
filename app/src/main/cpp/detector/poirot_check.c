#include "poirot_check.h"
#include "poirot.h"

__attribute__((noinline))
int check_poirot_hook(void) {
    uint32_t hits = POIROT_HOOK_CHECK(POIROT_CHECK_DIAGNOSTIC);
    int result = 0;
    if (poirot_hook_hit_count(hits & POIROT_CHECK_SHADOW_ALL) >= POIROT_DETECTION_MIN_HITS) {
        result |= POIROT_HOOK_SHADOW;
    }
    if ((hits & POIROT_CHECK_REDIRECT_ALL) != 0) {
        result |= POIROT_HOOK_REDIRECT;
    }
    if ((hits & POIROT_CHECK_HWPOINT_ALL) != 0) {
        result |= POIROT_HOOK_HWPOINT;
    }
    return result;
}
