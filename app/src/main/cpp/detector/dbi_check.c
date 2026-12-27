#include "dbi_check.h"

#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <ucontext.h>

#define DBI_SAMPLE_CAPACITY 8
#define DBI_ASYNC_SIGNAL SIGUSR2

typedef struct {
    volatile uint32_t sample_count;
    volatile uint32_t stop;
    volatile uint32_t active;
    volatile uint32_t watcher_ready;
    volatile uintptr_t pcs[DBI_SAMPLE_CAPACITY];
    uintptr_t async_begin;
    uintptr_t async_end;
    uintptr_t brk_expected;
} dbi_probe_state_t;

typedef struct {
    uint32_t available;
    uint32_t detected;
    uint32_t strong_count;
    uint32_t sample_count;
    uint32_t outside_count;
    uintptr_t pcs[DBI_SAMPLE_CAPACITY];
    uintptr_t async_begin;
    uintptr_t async_end;
    uint32_t trap_seen;
    uintptr_t trap_pc;
    uintptr_t trap_expected;
    uintptr_t trap_sp;
    uintptr_t trap_lr;
} dbi_result_t;

typedef struct {
    pthread_mutex_t lock;
    pthread_mutex_t watcher_lock;
    pthread_cond_t watcher_cond;
    dbi_probe_state_t state;
    pthread_t target;
    pthread_t watcher;
    struct sigaction old_async;
    struct sigaction old_trap;
    sigset_t old_mask;
    uint32_t async_installed;
    uint32_t trap_installed;
    uint32_t mask_saved;
    uint32_t watcher_started;
    uint32_t watcher_request;
    uint32_t watcher_done;
    uint32_t watcher_shutdown;
} detector_context_t;

typedef struct {
    volatile sig_atomic_t armed;
    volatile sig_atomic_t seen;
    volatile uintptr_t pc;
    volatile uintptr_t sp;
    volatile uintptr_t lr;
} trap_state_t;

_Static_assert(offsetof(dbi_probe_state_t, sample_count) == 0, "sample_count");
_Static_assert(offsetof(dbi_probe_state_t, stop) == 4, "stop");
_Static_assert(offsetof(dbi_probe_state_t, active) == 8, "active");
_Static_assert(offsetof(dbi_probe_state_t, watcher_ready) == 12, "watcher_ready");
_Static_assert(offsetof(dbi_probe_state_t, pcs) == 16, "pcs");
_Static_assert(offsetof(dbi_probe_state_t, async_begin) == 80, "async_begin");
_Static_assert(offsetof(dbi_probe_state_t, async_end) == 88, "async_end");
_Static_assert(offsetof(dbi_probe_state_t, brk_expected) == 96, "brk_expected");

#define DBI_TRACE_GUARD(result_ptr)                                             \
    do {                                                                        \
        dbi_result_t *_dbi_result_ptr = (result_ptr);                           \
        dbi_probe_state_t *_dbi_state = dbi_detector_begin();                   \
        if (_dbi_state == NULL) {                                               \
            dbi_detector_mark_unavailable(_dbi_result_ptr);                     \
            break;                                                              \
        }                                                                       \
        __asm__ volatile(                                                       \
                "adr x9, 1f\n"                                                  \
                "str x9, [%[state], %c[async_begin]]\n"                         \
                "adr x9, 4f\n"                                                  \
                "str x9, [%[state], %c[async_end]]\n"                           \
                "adr x9, 5f\n"                                                  \
                "str x9, [%[state], %c[brk_expected]]\n"                        \
                "1:\n"                                                          \
                "mov w10, #1\n"                                                 \
                "add x11, %[state], %c[active]\n"                               \
                "stlr w10, [x11]\n"                                             \
                "2:\n"                                                          \
                "ldr w10, [%[state], %c[sample_count]]\n"                       \
                "cmp w10, #8\n"                                                 \
                "b.hs 3f\n"                                                     \
                "ldr w10, [%[state], %c[stop]]\n"                               \
                "cbz w10, 2b\n"                                                 \
                "3:\n"                                                          \
                "stlr wzr, [x11]\n"                                             \
                "mov w10, #1\n"                                                 \
                "add x11, %[state], %c[stop]\n"                                 \
                "stlr w10, [x11]\n"                                             \
                "4:\n"                                                          \
                "5:\n"                                                          \
                "brk #0x4d2\n"                                                  \
                "6:\n"                                                          \
                :                                                               \
                : [state] "r"(_dbi_state),                                      \
                  [sample_count] "I"(offsetof(dbi_probe_state_t, sample_count)),\
                  [stop] "I"(offsetof(dbi_probe_state_t, stop)),                \
                  [active] "I"(offsetof(dbi_probe_state_t, active)),            \
                  [async_begin] "I"(offsetof(dbi_probe_state_t, async_begin)),  \
                  [async_end] "I"(offsetof(dbi_probe_state_t, async_end)),      \
                  [brk_expected] "I"(offsetof(dbi_probe_state_t, brk_expected))\
                : "x9", "x10", "x11", "memory", "cc");                          \
        dbi_detector_end(_dbi_state, _dbi_result_ptr);                          \
    } while (0)

#define DBI_TRACE_DETECTED()                                                    \
    ({                                                                          \
        dbi_result_t _dbi_trace_result;                                         \
        DBI_TRACE_GUARD(&_dbi_trace_result);                                    \
        _dbi_trace_result.detected;                                             \
    })

static detector_context_t g_context = {
        .lock = PTHREAD_MUTEX_INITIALIZER,
        .watcher_lock = PTHREAD_MUTEX_INITIALIZER,
        .watcher_cond = PTHREAD_COND_INITIALIZER,
};
static pthread_once_t g_watcher_once = PTHREAD_ONCE_INIT;
static _Thread_local trap_state_t g_trap;
static _Thread_local _Atomic(dbi_probe_state_t *) g_current;
static _Atomic uint32_t g_detected;

static uintptr_t get_context_pc(void *raw_context) {
    ucontext_t *context = raw_context;
    return (uintptr_t) context->uc_mcontext.pc;
}

static void forward_signal(const struct sigaction *action,
                           int signal,
                           siginfo_t *info,
                           void *raw_context) {
    if (action->sa_handler == SIG_IGN) {
        return;
    }
    if (action->sa_handler == SIG_DFL) {
        sigaction(signal, action, NULL);
        raise(signal);
        return;
    }

    if ((action->sa_flags & SA_SIGINFO) != 0) {
        action->sa_sigaction(signal, info, raw_context);
    } else {
        action->sa_handler(signal);
    }
}

static void async_handler(int signal, siginfo_t *info, void *raw_context) {
    dbi_probe_state_t *state =
            atomic_load_explicit(&g_current, memory_order_acquire);
    if (state == NULL) {
        forward_signal(&g_context.old_async, signal, info, raw_context);
        return;
    }
    if (__atomic_load_n(&state->active, __ATOMIC_RELAXED) == 0) {
        return;
    }

    uint32_t index =
            __atomic_load_n(&state->sample_count, __ATOMIC_RELAXED);
    if (index >= DBI_SAMPLE_CAPACITY) {
        return;
    }

    state->pcs[index] = get_context_pc(raw_context);
    __atomic_store_n(&state->sample_count, index + 1, __ATOMIC_RELEASE);
}

static void trap_handler(int signal, siginfo_t *info, void *raw_context) {
    dbi_probe_state_t *state =
            atomic_load_explicit(&g_current, memory_order_acquire);
    uintptr_t pc = get_context_pc(raw_context);
    if (state == NULL || g_trap.armed == 0) {
        forward_signal(&g_context.old_trap, signal, info, raw_context);
        return;
    }

    ucontext_t *context = raw_context;
    g_trap.pc = pc;
    g_trap.sp = (uintptr_t) context->uc_mcontext.sp;
    g_trap.lr = (uintptr_t) context->uc_mcontext.regs[30];
    g_trap.seen = 1;
    context->uc_mcontext.pc += 4;
}

static void *watchdog_main(void *arg) {
    detector_context_t *context = arg;
    dbi_probe_state_t *state = &context->state;

    for (;;) {
        pthread_mutex_lock(&context->watcher_lock);
        while (context->watcher_request == 0 &&
               context->watcher_shutdown == 0) {
            pthread_cond_wait(&context->watcher_cond,
                              &context->watcher_lock);
        }
        if (context->watcher_shutdown != 0) {
            pthread_mutex_unlock(&context->watcher_lock);
            return NULL;
        }

        context->watcher_request = 0;
        __atomic_store_n(&state->watcher_ready, 1, __ATOMIC_RELEASE);
        pthread_cond_broadcast(&context->watcher_cond);
        pthread_mutex_unlock(&context->watcher_lock);

        while (__atomic_load_n(&state->active, __ATOMIC_ACQUIRE) == 0 &&
               __atomic_load_n(&state->stop, __ATOMIC_RELAXED) == 0) {
            sched_yield();
        }

        const struct timespec pause = {.tv_nsec = 100000};
        for (uint32_t i = 0; i < DBI_SAMPLE_CAPACITY; ++i) {
            if (__atomic_load_n(&state->stop, __ATOMIC_ACQUIRE) != 0) {
                break;
            }

            uint32_t before =
                    __atomic_load_n(&state->sample_count, __ATOMIC_ACQUIRE);
            pthread_kill(context->target, DBI_ASYNC_SIGNAL);
            for (uint32_t retry = 0; retry < 200; ++retry) {
                if (__atomic_load_n(&state->sample_count,
                                    __ATOMIC_ACQUIRE) > before) {
                    break;
                }
                nanosleep(&pause, NULL);
            }
        }

        __atomic_store_n(&state->stop, 1, __ATOMIC_RELEASE);

        pthread_mutex_lock(&context->watcher_lock);
        context->watcher_done = 1;
        pthread_cond_broadcast(&context->watcher_cond);
        pthread_mutex_unlock(&context->watcher_lock);
    }
}

static void start_watcher_once(void) {
    detector_context_t *context = &g_context;
    if (pthread_create(&context->watcher, NULL, watchdog_main, context) == 0) {
        context->watcher_started = 1;
    }
}

static int request_watcher(detector_context_t *context) {
    if (pthread_mutex_lock(&context->watcher_lock) != 0) {
        return -1;
    }

    context->watcher_done = 0;
    context->watcher_request = 1;
    pthread_cond_signal(&context->watcher_cond);
    while (__atomic_load_n(&context->state.watcher_ready,
                           __ATOMIC_ACQUIRE) == 0) {
        pthread_cond_wait(&context->watcher_cond, &context->watcher_lock);
    }

    pthread_mutex_unlock(&context->watcher_lock);
    return 0;
}

static void wait_for_watcher(detector_context_t *context) {
    pthread_mutex_lock(&context->watcher_lock);
    while (context->watcher_done == 0) {
        pthread_cond_wait(&context->watcher_cond, &context->watcher_lock);
    }
    pthread_mutex_unlock(&context->watcher_lock);
}

static void restore_context(detector_context_t *context) {
    g_trap.armed = 0;

    if (context->trap_installed != 0) {
        sigaction(SIGTRAP, &context->old_trap, NULL);
    }
    if (context->async_installed != 0) {
        sigaction(DBI_ASYNC_SIGNAL, &context->old_async, NULL);
    }
    if (context->mask_saved != 0) {
        pthread_sigmask(SIG_SETMASK, &context->old_mask, NULL);
    }
    atomic_store_explicit(&g_current, NULL, memory_order_release);

    context->mask_saved = 0;
    context->trap_installed = 0;
    context->async_installed = 0;
}

static dbi_probe_state_t *dbi_detector_begin(void) {
    detector_context_t *context = &g_context;
    if (pthread_mutex_lock(&context->lock) != 0) {
        return NULL;
    }

    if (pthread_once(&g_watcher_once, start_watcher_once) != 0 ||
        context->watcher_started == 0) {
        pthread_mutex_unlock(&context->lock);
        return NULL;
    }

    memset(&context->state, 0, sizeof(context->state));
    memset(&g_trap, 0, sizeof(g_trap));

    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_sigaction = async_handler;
    action.sa_flags = SA_SIGINFO;
    sigemptyset(&action.sa_mask);
    if (sigaction(DBI_ASYNC_SIGNAL, &action, &context->old_async) != 0) {
        pthread_mutex_unlock(&context->lock);
        return NULL;
    }
    context->async_installed = 1;

    memset(&action, 0, sizeof(action));
    action.sa_sigaction = trap_handler;
    action.sa_flags = SA_SIGINFO;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGTRAP, &action, &context->old_trap) != 0) {
        restore_context(context);
        pthread_mutex_unlock(&context->lock);
        return NULL;
    }
    context->trap_installed = 1;

    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, DBI_ASYNC_SIGNAL);
    sigaddset(&signals, SIGTRAP);
    if (pthread_sigmask(SIG_UNBLOCK, &signals, &context->old_mask) != 0) {
        restore_context(context);
        pthread_mutex_unlock(&context->lock);
        return NULL;
    }
    context->mask_saved = 1;

    context->target = pthread_self();
    g_trap.armed = 1;
    atomic_store_explicit(&g_current, &context->state, memory_order_release);
    if (request_watcher(context) != 0) {
        restore_context(context);
        pthread_mutex_unlock(&context->lock);
        return NULL;
    }
    return &context->state;
}

static void dbi_detector_end(dbi_probe_state_t *state, dbi_result_t *result) {
    detector_context_t *context = &g_context;
    __atomic_store_n(&state->active, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&state->stop, 1, __ATOMIC_RELEASE);
    wait_for_watcher(context);

    memset(result, 0, sizeof(*result));
    result->available = 1;
    result->sample_count = __atomic_load_n(
            &state->sample_count, __ATOMIC_ACQUIRE);
    if (result->sample_count > DBI_SAMPLE_CAPACITY) {
        result->sample_count = DBI_SAMPLE_CAPACITY;
    }

    result->async_begin = state->async_begin;
    result->async_end = state->async_end;
    for (uint32_t i = 0; i < result->sample_count; ++i) {
        uintptr_t pc = state->pcs[i];
        result->pcs[i] = pc;
        if (pc < state->async_begin || pc >= state->async_end) {
            result->outside_count++;
        }
    }

    result->trap_seen = g_trap.seen != 0;
    result->trap_pc = g_trap.pc;
    result->trap_expected = state->brk_expected;
    result->trap_sp = g_trap.sp;
    result->trap_lr = g_trap.lr;

    if (result->outside_count != 0) {
        result->strong_count++;
    }
    if (result->trap_seen == 0 ||
        result->trap_pc != result->trap_expected) {
        result->strong_count++;
    }
    if (result->strong_count != 0) {
        atomic_store_explicit(&g_detected, 1, memory_order_release);
    }
    result->detected =
            atomic_load_explicit(&g_detected, memory_order_acquire);

    restore_context(context);
    pthread_mutex_unlock(&context->lock);
}

static void dbi_detector_mark_unavailable(dbi_result_t *result) {
    memset(result, 0, sizeof(*result));
    result->detected =
            atomic_load_explicit(&g_detected, memory_order_acquire);
}

static uint32_t dbi_detector_is_detected(void) {
    return atomic_load_explicit(&g_detected, memory_order_acquire);
}

static void stop_watcher(void) __attribute__((destructor));

static void stop_watcher(void) {
    detector_context_t *context = &g_context;
    if (context->watcher_started == 0 ||
        pthread_mutex_lock(&context->lock) != 0) {
        return;
    }

    pthread_mutex_lock(&context->watcher_lock);
    context->watcher_shutdown = 1;
    pthread_cond_signal(&context->watcher_cond);
    pthread_mutex_unlock(&context->watcher_lock);

    pthread_join(context->watcher, NULL);
    context->watcher_started = 0;
    pthread_mutex_unlock(&context->lock);
}

__attribute__((noinline))
int check_dbi_trace(void) {
    dbi_result_t result;
    DBI_TRACE_GUARD(&result);
    if (!result.available) return -1;
    return result.detected != 0 ? 1 : 0;
}
