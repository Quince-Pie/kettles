#ifndef PROFILE_H
#define PROFILE_H

/* Reusable Tracy v0.15.0 C API wrapper — keep this header in your project.
 * When TRACY=0 (the default), macros expand to typed, scoped no-ops so plain
 * builds need neither Tracy headers nor pkg-config while preserving exact C23
 * type, format-string, and variable-usage checks across every TracyC.h macro. */

#ifdef TRACY_ENABLE
#include <tracy/TracyC.h>
#else
#include <stddef.h>
#include <stdint.h>

enum TracyPlotFormatEnum {
    TracyPlotFormatNumber,
    TracyPlotFormatMemory,
    TracyPlotFormatPercentage,
    TracyPlotFormatWatt,
};

enum TracyMessageSeverity {
    TracyMessageSeverityTrace,
    TracyMessageSeverityDebug,
    TracyMessageSeverityInfo,
    TracyMessageSeverityWarning,
    TracyMessageSeverityError,
    TracyMessageSeverityFatal,
};

#ifndef TracyFunction
#define TracyFunction __func__
#endif
#ifndef TracyFile
#define TracyFile __FILE__
#endif
#ifndef TracyLine
#define TracyLine __LINE__
#endif

typedef struct {
    int unused_;
} TracyCZoneCtx;

struct tracy_c_lock_ctx_stub_;
struct tracy_c_shared_lock_ctx_stub_;
typedef struct tracy_c_lock_ctx_stub_ *TracyCLockCtx;
typedef struct tracy_c_shared_lock_ctx_stub_ *TracyCSharedLockCtx;

static inline void tracy_c_str_stub_(const char *txt)
{
    (void)txt;
}

static inline void tracy_c_bytes_stub_(const char *txt, size_t size)
{
    (void)txt;
    (void)size;
}

static inline int tracy_c_zone_begin_stub_(const char *name, uint32_t color, int32_t depth,
                                           int32_t active)
{
    (void)name;
    (void)color;
    (void)depth;
    (void)active;
    return 0;
}

static inline void tracy_c_zone_end_stub_(TracyCZoneCtx ctx)
{
    (void)ctx;
}

static inline void tracy_c_zone_bytes_stub_(TracyCZoneCtx ctx, const char *txt, size_t size)
{
    (void)ctx;
    (void)txt;
    (void)size;
}

[[gnu::format(printf, 2, 3)]] static inline void tracy_c_zone_fmt_stub_(TracyCZoneCtx ctx,
                                                                        const char *fmt, ...)
{
    (void)ctx;
    (void)fmt;
}

static inline void tracy_c_zone_color_stub_(TracyCZoneCtx ctx, uint32_t color)
{
    (void)ctx;
    (void)color;
}

static inline void tracy_c_zone_value_stub_(TracyCZoneCtx ctx, uint64_t value)
{
    (void)ctx;
    (void)value;
}

static inline void tracy_c_mem_alloc_stub_(const void *ptr, size_t size, int32_t depth,
                                           const char *name)
{
    (void)ptr;
    (void)size;
    (void)depth;
    (void)name;
}

static inline void tracy_c_mem_free_stub_(const void *ptr, int32_t depth, const char *name)
{
    (void)ptr;
    (void)depth;
    (void)name;
}

static inline void tracy_c_mem_discard_stub_(const char *name, int32_t depth)
{
    (void)name;
    (void)depth;
}

static inline void tracy_c_frame_image_stub_(const void *image, uint16_t width, uint16_t height,
                                             uint8_t offset, int32_t flip)
{
    (void)image;
    (void)width;
    (void)height;
    (void)offset;
    (void)flip;
}

static inline void tracy_c_plot_stub_(const char *name, double val)
{
    (void)name;
    (void)val;
}

static inline void tracy_c_plot_float_stub_(const char *name, float val)
{
    (void)name;
    (void)val;
}

static inline void tracy_c_plot_int_stub_(const char *name, int64_t val)
{
    (void)name;
    (void)val;
}

static inline void tracy_c_plot_config_stub_(const char *name, int32_t type, int32_t step,
                                             int32_t fill, uint32_t color)
{
    (void)name;
    (void)type;
    (void)step;
    (void)fill;
    (void)color;
}

static inline void tracy_c_msg_stub_(const char *txt, size_t size, int32_t color, int32_t depth)
{
    (void)txt;
    (void)size;
    (void)color;
    (void)depth;
}

static inline void tracy_c_msg_lit_stub_(const char *txt, int32_t color, int32_t depth)
{
    (void)txt;
    (void)color;
    (void)depth;
}

static inline void tracy_c_lock_announce_stub_(TracyCLockCtx *lock)
{
    *lock = nullptr;
}

static inline void tracy_c_lock_stub_(TracyCLockCtx lock, int32_t acquired)
{
    (void)lock;
    (void)acquired;
}

static inline void tracy_c_lock_name_stub_(TracyCLockCtx lock, const char *name, size_t size)
{
    (void)lock;
    (void)name;
    (void)size;
}

static inline void tracy_c_shared_lock_announce_stub_(TracyCSharedLockCtx *lock)
{
    *lock = nullptr;
}

static inline void tracy_c_shared_lock_stub_(TracyCSharedLockCtx lock, int32_t acquired)
{
    (void)lock;
    (void)acquired;
}

static inline void tracy_c_shared_lock_name_stub_(TracyCSharedLockCtx lock, const char *name,
                                                  size_t size)
{
    (void)lock;
    (void)name;
    (void)size;
}

[[gnu::format(printf, 2, 3)]] static inline uint32_t
tracy_c_section_enter_stub_(uint16_t category, const char *fmt, ...)
{
    (void)category;
    (void)fmt;
    return 0;
}

static inline void tracy_c_section_leave_stub_(uint32_t id)
{
    (void)id;
}

[[gnu::format(printf, 2, 3)]] static inline void tracy_c_section_setup_stub_(uint16_t category,
                                                                             const char *fmt, ...)
{
    (void)category;
    (void)fmt;
}

#define TracyCSetThreadName(name)                                                                  \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_str_stub_(name);                                                               \
        }                                                                                          \
    } while (0)

#define TracyCZone(ctx, active)                                                                    \
    TracyCZoneCtx ctx = {false ? tracy_c_zone_begin_stub_(nullptr, 0, 0, (active)) : 0}
#define TracyCZoneN(ctx, name, active)                                                             \
    TracyCZoneCtx ctx = {false ? tracy_c_zone_begin_stub_((name), 0, 0, (active)) : 0}
#define TracyCZoneC(ctx, color, active)                                                            \
    TracyCZoneCtx ctx = {false ? tracy_c_zone_begin_stub_(nullptr, (color), 0, (active)) : 0}
#define TracyCZoneNC(ctx, name, color, active)                                                     \
    TracyCZoneCtx ctx = {false ? tracy_c_zone_begin_stub_((name), (color), 0, (active)) : 0}
#define TracyCZoneS(ctx, depth, active)                                                            \
    TracyCZoneCtx ctx = {false ? tracy_c_zone_begin_stub_(nullptr, 0, (depth), (active)) : 0}
#define TracyCZoneNS(ctx, name, depth, active)                                                     \
    TracyCZoneCtx ctx = {false ? tracy_c_zone_begin_stub_((name), 0, (depth), (active)) : 0}
#define TracyCZoneCS(ctx, color, depth, active)                                                    \
    TracyCZoneCtx ctx = {false ? tracy_c_zone_begin_stub_(nullptr, (color), (depth), (active)) : 0}
#define TracyCZoneNCS(ctx, name, color, depth, active)                                             \
    TracyCZoneCtx ctx = {false ? tracy_c_zone_begin_stub_((name), (color), (depth), (active)) : 0}

#define TracyCZoneEnd(ctx)                                                                         \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_zone_end_stub_(ctx);                                                           \
        }                                                                                          \
    } while (0)
#define TracyCZoneText(ctx, txt, size)                                                             \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_zone_bytes_stub_((ctx), (txt), (size));                                        \
        }                                                                                          \
    } while (0)
#define TracyCZoneTextF(ctx, ...)                                                                  \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_zone_fmt_stub_((ctx), __VA_ARGS__);                                            \
        }                                                                                          \
    } while (0)
#define TracyCZoneName(ctx, txt, size)                                                             \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_zone_bytes_stub_((ctx), (txt), (size));                                        \
        }                                                                                          \
    } while (0)
#define TracyCZoneNameF(ctx, ...)                                                                  \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_zone_fmt_stub_((ctx), __VA_ARGS__);                                            \
        }                                                                                          \
    } while (0)
#define TracyCZoneColor(ctx, color)                                                                \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_zone_color_stub_((ctx), (color));                                              \
        }                                                                                          \
    } while (0)
#define TracyCZoneValue(ctx, value)                                                                \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_zone_value_stub_((ctx), (value));                                              \
        }                                                                                          \
    } while (0)

#define TracyCAlloc(ptr, size)                                                                     \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_mem_alloc_stub_((ptr), (size), 0, nullptr);                                    \
        }                                                                                          \
    } while (0)
#define TracyCFree(ptr)                                                                            \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_mem_free_stub_((ptr), 0, nullptr);                                             \
        }                                                                                          \
    } while (0)
#define TracyCMemoryDiscard(name)                                                                  \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_mem_discard_stub_((name), 0);                                                  \
        }                                                                                          \
    } while (0)
#define TracyCAllocN(ptr, size, name)                                                              \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_mem_alloc_stub_((ptr), (size), 0, (name));                                     \
        }                                                                                          \
    } while (0)
#define TracyCFreeN(ptr, name)                                                                     \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_mem_free_stub_((ptr), 0, (name));                                              \
        }                                                                                          \
    } while (0)
#define TracyCAllocS(ptr, size, depth)                                                             \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_mem_alloc_stub_((ptr), (size), (depth), nullptr);                              \
        }                                                                                          \
    } while (0)
#define TracyCFreeS(ptr, depth)                                                                    \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_mem_free_stub_((ptr), (depth), nullptr);                                       \
        }                                                                                          \
    } while (0)
#define TracyCMemoryDiscardS(name, depth)                                                          \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_mem_discard_stub_((name), (depth));                                            \
        }                                                                                          \
    } while (0)
#define TracyCAllocNS(ptr, size, depth, name)                                                      \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_mem_alloc_stub_((ptr), (size), (depth), (name));                               \
        }                                                                                          \
    } while (0)
#define TracyCFreeNS(ptr, depth, name)                                                             \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_mem_free_stub_((ptr), (depth), (name));                                        \
        }                                                                                          \
    } while (0)

#define TracyCFrameMark ((void)0)
#define TracyCFrameMarkNamed(name)                                                                 \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_str_stub_(name);                                                               \
        }                                                                                          \
    } while (0)
#define TracyCFrameMarkStart(name)                                                                 \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_str_stub_(name);                                                               \
        }                                                                                          \
    } while (0)
#define TracyCFrameMarkEnd(name)                                                                   \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_str_stub_(name);                                                               \
        }                                                                                          \
    } while (0)
#define TracyCFrameImage(image, width, height, offset, flip)                                       \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_frame_image_stub_((image), (width), (height), (offset), (flip));               \
        }                                                                                          \
    } while (0)

#define TracyCPlot(name, val)                                                                      \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_plot_stub_((name), (val));                                                     \
        }                                                                                          \
    } while (0)
#define TracyCPlotF(name, val)                                                                     \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_plot_float_stub_((name), (val));                                               \
        }                                                                                          \
    } while (0)
#define TracyCPlotI(name, val)                                                                     \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_plot_int_stub_((name), (val));                                                 \
        }                                                                                          \
    } while (0)
#define TracyCPlotConfig(name, type, step, fill, color)                                            \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_plot_config_stub_((name), (type), (step), (fill), (color));                    \
        }                                                                                          \
    } while (0)
#define TracyCAppInfo(txt, size)                                                                   \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_bytes_stub_((txt), (size));                                                    \
        }                                                                                          \
    } while (0)

#define TracyCMessage(txt, size)                                                                   \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_msg_stub_((txt), (size), 0, 0);                                                \
        }                                                                                          \
    } while (0)
#define TracyCMessageL(txt)                                                                        \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_msg_lit_stub_((txt), 0, 0);                                                    \
        }                                                                                          \
    } while (0)
#define TracyCMessageC(txt, size, color)                                                           \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_msg_stub_((txt), (size), (color), 0);                                          \
        }                                                                                          \
    } while (0)
#define TracyCMessageLC(txt, color)                                                                \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_msg_lit_stub_((txt), (color), 0);                                              \
        }                                                                                          \
    } while (0)
#define TracyCMessageS(txt, size, depth)                                                           \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_msg_stub_((txt), (size), 0, (depth));                                          \
        }                                                                                          \
    } while (0)
#define TracyCMessageLS(txt, depth)                                                                \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_msg_lit_stub_((txt), 0, (depth));                                              \
        }                                                                                          \
    } while (0)
#define TracyCMessageCS(txt, size, color, depth)                                                   \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_msg_stub_((txt), (size), (color), (depth));                                    \
        }                                                                                          \
    } while (0)
#define TracyCMessageLCS(txt, color, depth)                                                        \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_msg_lit_stub_((txt), (color), (depth));                                        \
        }                                                                                          \
    } while (0)

#define TracyCLockAnnounce(lock)                                                                   \
    do {                                                                                           \
        tracy_c_lock_announce_stub_(&(lock));                                                      \
    } while (0)
#define TracyCLockTerminate(lock)                                                                  \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_lock_stub_((lock), 0);                                                         \
        }                                                                                          \
    } while (0)
#define TracyCLockBeforeLock(lock)                                                                 \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_lock_stub_((lock), 0);                                                         \
        }                                                                                          \
    } while (0)
#define TracyCLockAfterLock(lock)                                                                  \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_lock_stub_((lock), 0);                                                         \
        }                                                                                          \
    } while (0)
#define TracyCLockBeforeUnlock(lock)                                                               \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_lock_stub_((lock), 0);                                                         \
        }                                                                                          \
    } while (0)
#define TracyCLockAfterTryLock(lock, acquired)                                                     \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_lock_stub_((lock), (acquired));                                                \
        }                                                                                          \
    } while (0)
#define TracyCLockMark(lock)                                                                       \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_lock_stub_((lock), 0);                                                         \
        }                                                                                          \
    } while (0)
#define TracyCLockCustomName(lock, name, nameSz)                                                   \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_lock_name_stub_((lock), (name), (nameSz));                                     \
        }                                                                                          \
    } while (0)

#define TracyCSharedLockAnnounce(lock)                                                             \
    do {                                                                                           \
        tracy_c_shared_lock_announce_stub_(&(lock));                                               \
    } while (0)
#define TracyCSharedLockTerminate(lock)                                                            \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_shared_lock_stub_((lock), 0);                                                  \
        }                                                                                          \
    } while (0)
#define TracyCSharedLockBeforeLock(lock)                                                           \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_shared_lock_stub_((lock), 0);                                                  \
        }                                                                                          \
    } while (0)
#define TracyCSharedLockAfterLock(lock)                                                            \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_shared_lock_stub_((lock), 0);                                                  \
        }                                                                                          \
    } while (0)
#define TracyCSharedLockBeforeUnlock(lock)                                                         \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_shared_lock_stub_((lock), 0);                                                  \
        }                                                                                          \
    } while (0)
#define TracyCSharedLockAfterTryLock(lock, acquired)                                               \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_shared_lock_stub_((lock), (acquired));                                         \
        }                                                                                          \
    } while (0)
#define TracyCSharedLockBeforeSharedLock(lock)                                                     \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_shared_lock_stub_((lock), 0);                                                  \
        }                                                                                          \
    } while (0)
#define TracyCSharedLockAfterSharedLock(lock)                                                      \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_shared_lock_stub_((lock), 0);                                                  \
        }                                                                                          \
    } while (0)
#define TracyCSharedLockBeforeSharedUnlock(lock)                                                   \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_shared_lock_stub_((lock), 0);                                                  \
        }                                                                                          \
    } while (0)
#define TracyCSharedLockAfterTrySharedLock(lock, acquired)                                         \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_shared_lock_stub_((lock), (acquired));                                         \
        }                                                                                          \
    } while (0)
#define TracyCSharedLockMark(lock)                                                                 \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_shared_lock_stub_((lock), 0);                                                  \
        }                                                                                          \
    } while (0)
#define TracyCSharedLockCustomName(lock, name, nameSz)                                             \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_shared_lock_name_stub_((lock), (name), (nameSz));                              \
        }                                                                                          \
    } while (0)

#define TracyCSectionEnter(...) (false ? tracy_c_section_enter_stub_(0, __VA_ARGS__) : UINT32_C(0))
#define TracyCSectionEnterCategory(category, ...)                                                  \
    (false ? tracy_c_section_enter_stub_((category), __VA_ARGS__) : UINT32_C(0))
#define TracyCSectionLeave(id)                                                                     \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_section_leave_stub_(id);                                                       \
        }                                                                                          \
    } while (0)
#define TracyCSectionSetup(category, ...)                                                          \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_section_setup_stub_((category), __VA_ARGS__);                                  \
        }                                                                                          \
    } while (0)

#define TracyCIsConnected (0)
#define TracyCIsStarted (0)

#define TracyCBeginSamplingProfiling() (0)
#define TracyCEndSamplingProfiling() ((void)0)

#ifdef TRACY_FIBERS
#define TracyCFiberEnter(fiber)                                                                    \
    do {                                                                                           \
        if (false) {                                                                               \
            tracy_c_str_stub_(fiber);                                                              \
        }                                                                                          \
    } while (0)
#define TracyCFiberLeave ((void)0)
#endif

#endif

#endif
