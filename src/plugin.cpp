#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <cstdarg>
#include <cstring>
#include <cmath>
#include <atomic>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <vector>

#include "hook.hpp"

#define CTF_STR_IMPL(x) #x
#define CTF_STR(x) CTF_STR_IMPL(x)
#ifndef MOD_VERSION
#define MOD_VERSION dev
#endif

// ============================================================================
// Minimal SCS Telemetry SDK definitions (v1.00 / v1.01)
// ============================================================================
using scs_u32_t    = uint32_t;
using scs_s32_t    = int32_t;
using scs_result_t = int32_t;
using scs_log_t    = void (*)(scs_s32_t type, const char* message);

static constexpr scs_result_t SCS_RESULT_ok                  = 0;
static constexpr scs_result_t SCS_RESULT_unsupported         = -1;
static constexpr scs_u32_t    SCS_TELEMETRY_VERSION_1_00     = 0x00010000;
static constexpr scs_u32_t    SCS_TELEMETRY_VERSION_1_01     = 0x00010001;
static constexpr scs_s32_t    SCS_LOG_TYPE_message           = 0;
static constexpr scs_s32_t    SCS_LOG_TYPE_warning           = 1;
static constexpr scs_s32_t    SCS_LOG_TYPE_error             = 2;

struct scs_sdk_init_params_v100_t {
    const char* game_id;
    const char* game_name;
    scs_u32_t   game_version;
    scs_log_t   log;
};

struct scs_telemetry_init_params_v100_t {
    scs_sdk_init_params_v100_t common;
};

// ============================================================================
// ETS2 1.62.3.3 PE fingerprint & RVAs (imagebase 0x140000000)
// ============================================================================
static constexpr uint32_t kExpectedTimeDateStamp = 0x6AF6FD2Fu;
static constexpr uint32_t kExpectedSizeOfImage   = 0x039F8000u;

namespace rva {
    // Functions (named to match mp_traffic_* symbols)
    static constexpr uintptr_t blend_update         = 0x00AD6B30; // mp_traffic_blend_update
    static constexpr uintptr_t sync_update          = 0x012F8930; // mp_traffic_sync_update
    static constexpr uintptr_t on_sync_mask_change  = 0x0129C560; // mp_traffic_on_sync_mask_change
    static constexpr uintptr_t set_collision_active = 0x012DE760; // mp_traffic_set_collision_active
    static constexpr uintptr_t check_overlap        = 0x01313250; // mp_traffic_check_box_overlap
    static constexpr uintptr_t transform_local_pos  = 0x013CFA50; // mp_traffic_transform_local_pos
    static constexpr uintptr_t net_detach_primary   = 0x012F4430; // mp_traffic_net_detach_4430
    static constexpr uintptr_t net_detach_secondary = 0x012F4480; // mp_traffic_net_detach_4480
    static constexpr uintptr_t recreate_tasks_2to1  = 0x0129CC20; // mp_traffic_recreate_tasks_2to1
    static constexpr uintptr_t on_owner_change_ai   = 0x0129BD30; // mp_traffic_on_owner_change_ai
    static constexpr uintptr_t eval_lane_pose       = 0x012B7310; // mp_traffic_eval_lane_pose

    // Globals
    static constexpr uintptr_t g_time_mgr_ptr       = 0x03714FF0; // g_mp_time_mgr_ptr (+2872 = uint64 us clock)
    static constexpr uintptr_t g_overlap_mask       = 0x030AA8F0; // g_mp_traffic_overlap_mask
}

// Verified prologues for ETS2 1.62.3.3 (all zero RIP-relative bytes)
static const uint8_t kPrologue_blend_update[15] = {
    0x4C, 0x8B, 0xDC, 0x49, 0x89, 0x5B, 0x10, 0x49,
    0x89, 0x7B, 0x18, 0x4D, 0x89, 0x73, 0x20
};
static const uint8_t kPrologue_sync_update[20] = {
    0x4C, 0x89, 0x44, 0x24, 0x18, 0x55, 0x56, 0x57,
    0x48, 0x8D, 0x6C, 0x24, 0xD0, 0x48, 0x81, 0xEC,
    0x30, 0x01, 0x00, 0x00
};
static const uint8_t kPrologue_on_sync_mask_change[16] = {
    0x48, 0x8B, 0xC4, 0x55, 0x57, 0x48, 0x8D, 0x68,
    0xB8, 0x48, 0x81, 0xEC, 0x38, 0x01, 0x00, 0x00
};
static const uint8_t kPrologue_set_collision_active[14] = {
    0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83,
    0xEC, 0x20, 0x0F, 0xB6, 0x41, 0x18
};
static const uint8_t kPrologue_net_detach_primary[16] = {
    0x40, 0x53, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8B,
    0x81, 0x18, 0x03, 0x00, 0x00, 0x48, 0x8B, 0xD9
};
static const uint8_t kPrologue_net_detach_secondary[16] = {
    0x40, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8B,
    0x81, 0x18, 0x03, 0x00, 0x00, 0x48, 0x8B, 0xF9
};
static const uint8_t kPrologue_recreate_tasks_2to1[15] = {
    0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x6C,
    0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18
};
static const uint8_t kPrologue_on_owner_change_ai[15] = {
    0x66, 0x89, 0x54, 0x24, 0x10, 0x4C, 0x8B, 0xDC,
    0x55, 0x53, 0x57, 0x49, 0x8D, 0x6B, 0xA1
};

// ============================================================================
// Function pointer types
// ============================================================================
using fn_blend_update_t         = int64_t (__fastcall*)(uintptr_t blend, uintptr_t net_pkt, uintptr_t eval_t_ptr);
using fn_sync_update_t          = uintptr_t (__fastcall*)(uintptr_t sync, uintptr_t out_pose, int64_t a3, uintptr_t cur_pose);
using fn_on_sync_mask_change_t  = char (__fastcall*)(uintptr_t sync, char old_mask);
using fn_set_collision_active_t = char (__fastcall*)(uintptr_t body, char enable, char a3);
using fn_check_overlap_t        = char (__fastcall*)(uintptr_t phys_veh, void* out_hit48, uint32_t mask,
                                                     void* pos_start, void* pos_end, float* half_ext, uintptr_t quat_ptr);
using fn_transform_local_pos_t  = void (__fastcall*)(void* placement_inout, float* local_xyz);
using fn_net_detach_primary_t   = int64_t (__fastcall*)(uintptr_t net_obj);
using fn_net_detach_secondary_t = void (__fastcall*)(uintptr_t net_obj, int16_t a2);
using fn_recreate_tasks_2to1_t  = void (__fastcall*)(uintptr_t ai, uintptr_t out_lane_pair);
using fn_on_owner_change_ai_t   = int64_t (__fastcall*)(uintptr_t ai, int16_t new_owner, char is_now_local);
using fn_eval_lane_pose_t       = double (__fastcall*)(uintptr_t lane, void* out_pose32, float dist, float lat_off);

// ============================================================================
// Global state
// ============================================================================
static HMODULE                    g_self_module = nullptr;
static uintptr_t                  g_exe_base    = 0;
static scs_log_t                  g_scs_log     = nullptr;
static FILE*                      g_log_file    = nullptr;
static std::mutex                 g_log_mtx;
static ctf::HookManager           g_hooks;
static bool                       g_hooks_active = false;

static fn_blend_update_t          g_orig_blend_update         = nullptr;
static fn_sync_update_t           g_orig_sync_update          = nullptr;
static fn_on_sync_mask_change_t   g_orig_on_sync_mask_change  = nullptr;
static fn_set_collision_active_t  g_orig_set_collision_active = nullptr;
static fn_net_detach_primary_t    g_orig_net_detach_primary   = nullptr;
static fn_net_detach_secondary_t  g_orig_net_detach_secondary = nullptr;
static fn_recreate_tasks_2to1_t   g_orig_recreate_tasks_2to1  = nullptr;
static fn_on_owner_change_ai_t    g_orig_on_owner_change_ai   = nullptr;

static fn_check_overlap_t         g_fn_check_overlap          = nullptr;
static fn_transform_local_pos_t   g_fn_transform_local_pos    = nullptr;
static fn_eval_lane_pose_t        g_fn_eval_lane_pose         = nullptr;

// Deferred collision re-enable state (Fix C v2: always verify AFTER 4->2 snap)
struct DeferredEntry {
    uint64_t start_ms      = 0;
    uint64_t last_check_ms = 0; // 0 = check immediately on first sync_update after snap
    bool     was_blocked   = false;
};
static std::mutex                              g_defer_mtx;
static std::unordered_map<uintptr_t, DeferredEntry> g_deferred_syncs;

// TLS guard for suppressing set_collision_active inside on_sync_mask_change
static thread_local uintptr_t g_suppress_body = 0;

// Runtime toggle (Ctrl+F9)
static std::atomic<bool>     g_fixes_enabled{true};
static std::atomic<bool>     g_flush_deferred{false};
static std::atomic<bool>     g_stop_hotkey_thread{false};
static std::thread           g_hotkey_thread;

// Telemetry counters
static std::atomic<uint64_t> g_cnt_blend_suppressed{0};
static std::atomic<uint64_t> g_cnt_sync328_reset{0};
static std::atomic<uint64_t> g_cnt_col_fast_clear{0};
static std::atomic<uint64_t> g_cnt_col_deferred{0};
static std::atomic<uint64_t> g_cnt_col_restored_clear{0};
static std::atomic<uint64_t> g_cnt_col_restored_timeout{0};
static std::atomic<uint64_t> g_cnt_col_cancelled{0};
static std::atomic<uint64_t> g_cnt_takeover_dist_fixed{0};
static std::atomic<uint64_t> g_cnt_lane2to1_fallback{0};
static std::atomic<uint64_t> g_last_stats_ms{0};

static constexpr uint64_t kCollisionRetryIntervalMs = 100;
static constexpr uint64_t kCollisionMaxDeferMs      = 5000;

// ============================================================================
// Logging helpers
// ============================================================================
static void log_msg(scs_s32_t scs_level, const char* fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    {
        std::lock_guard<std::mutex> lk(g_log_mtx);
        if (g_log_file) {
            SYSTEMTIME st{};
            GetLocalTime(&st);
            std::fprintf(g_log_file, "[%02u:%02u:%02u.%03u] %s\n",
                         st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, buf);
            std::fflush(g_log_file);
        }
    }
    if (g_scs_log) {
        char scs_buf[544];
        std::snprintf(scs_buf, sizeof(scs_buf), "[convoy_traffic_fix] %s", buf);
        g_scs_log(scs_level, scs_buf);
    }
}

static void maybe_log_periodic_stats() {
    uint64_t now = GetTickCount64();
    uint64_t prev = g_last_stats_ms.load(std::memory_order_relaxed);
    if (now - prev >= 60000) {
        if (g_last_stats_ms.compare_exchange_strong(prev, now)) {
            log_msg(SCS_LOG_TYPE_message,
                    "stats: blend_suppressed=%llu sync328_reset=%llu takeover_dist_fixed=%llu "
                    "col_fast=%llu col_deferred=%llu col_clear=%llu col_timeout=%llu col_cancel=%llu lane2to1=%llu",
                    g_cnt_blend_suppressed.load(),
                    g_cnt_sync328_reset.load(),
                    g_cnt_takeover_dist_fixed.load(),
                    g_cnt_col_fast_clear.load(),
                    g_cnt_col_deferred.load(),
                    g_cnt_col_restored_clear.load(),
                    g_cnt_col_restored_timeout.load(),
                    g_cnt_col_cancelled.load(),
                    g_cnt_lane2to1_fallback.load());
        }
    }
}

// ============================================================================
// Overlap check helper (mirrors mp_traffic_overlap_check_caller)
// ============================================================================
struct alignas(16) Placement32 {
    uint8_t data[32];
};

static bool check_vehicle_overlap(uintptr_t ai) {
    if (!ai || !g_fn_check_overlap || !g_fn_transform_local_pos) {
        return false;
    }
    const uintptr_t phys_veh = *reinterpret_cast<const uintptr_t*>(ai + 568);
    if (!phys_veh) {
        return false;
    }

    const float min_x = *reinterpret_cast<const float*>(ai + 72);
    const float min_y = *reinterpret_cast<const float*>(ai + 76);
    const float min_z = *reinterpret_cast<const float*>(ai + 80);
    const float max_x = *reinterpret_cast<const float*>(ai + 84);
    const float max_y = *reinterpret_cast<const float*>(ai + 88);
    const float max_z = *reinterpret_cast<const float*>(ai + 92);

    float half_ext[4];
    half_ext[0] = (max_x - min_x) - 0.075000003f;
    half_ext[1] = 0.1f;
    half_ext[2] = (max_z - min_z) - 0.075000003f;
    half_ext[3] = 0.0f;

    // Guard against uninitialized bounding boxes
    if (half_ext[0] <= 0.05f || half_ext[2] <= 0.05f) {
        return false;
    }

    Placement32 pos_start{}, pos_end{};
    std::memcpy(pos_start.data, reinterpret_cast<const void*>(ai + 40), 32);
    std::memcpy(pos_end.data,   reinterpret_cast<const void*>(ai + 40), 32);

    float local_start[4];
    local_start[0] = (min_x + max_x) * 0.5f;
    local_start[1] = ((min_y + max_y) * 0.5f) - (((max_y - min_y) * 0.5f) - 0.40000001f);
    local_start[2] = (min_z + max_z) * 0.5f;
    local_start[3] = 0.0f;
    g_fn_transform_local_pos(&pos_start, local_start);

    float local_end[4];
    local_end[0] = (min_x + max_x) * 0.5f;
    local_end[1] = (((max_y - min_y) + (min_y + max_y)) * 0.5f) - 0.40000001f;
    local_end[2] = (min_z + max_z) * 0.5f;
    local_end[3] = 0.0f;
    g_fn_transform_local_pos(&pos_end, local_end);

    alignas(16) uint8_t hit_result[64]{};
    const uint32_t mask = *reinterpret_cast<const uint32_t*>(g_exe_base + rva::g_overlap_mask);

    const char hit = g_fn_check_overlap(
        phys_veh,
        hit_result,
        mask,
        &pos_start,
        &pos_end,
        half_ext,
        ai + 56
    );
    return hit != 0;
}

static void remove_deferred_sync(uintptr_t sync) {
    if (!sync) return;
    std::lock_guard<std::mutex> lk(g_defer_mtx);
    if (g_deferred_syncs.erase(sync) > 0) {
        g_cnt_col_cancelled.fetch_add(1, std::memory_order_relaxed);
    }
}

// ============================================================================
// Hook 1: Fix A+B (fix_clean) on mp_traffic_blend_update
// ============================================================================
static int64_t __fastcall hk_blend_update(uintptr_t blend, uintptr_t net_pkt, uintptr_t eval_t_ptr) {
    if (g_fixes_enabled.load(std::memory_order_relaxed) && blend && net_pkt) {
        const uintptr_t interp = blend - 128;
        const uint8_t state = *reinterpret_cast<const uint8_t*>(interp);
        if (state == 4) {
            const int64_t T_0 = *reinterpret_cast<const int64_t*>(interp + 16);
            const auto* t_A_ptr = *reinterpret_cast<const int64_t* const*>(net_pkt + 88);
            const auto* t_B_ptr = *reinterpret_cast<const int64_t* const*>(net_pkt + 96);
            if (t_A_ptr && t_B_ptr) {
                const int64_t t_A = *t_A_ptr;
                const int64_t t_B = *t_B_ptr;
                // Still inside v18 == 4 (waiting for two packets after T_0):
                // suppress bogus blend error so interp_eval does not self-integrate cur_off.
                if (!(t_B > T_0 && t_A > T_0)) {
                    // Zero pos_err (blend+72) and cur_off (blend+104)
                    std::memset(reinterpret_cast<void*>(blend + 72),  0, 16);
                    std::memset(reinterpret_cast<void*>(blend + 104), 0, 16);

                    // Identity quat_err (blend+88) and cur_quat (blend+120): {1.0f, 0, 0, 0}
                    static constexpr uint64_t kQuatIdentityLo = 0x3F800000ULL; // float 1.0f, 0.0f
                    *reinterpret_cast<uint64_t*>(blend + 88)  = kQuatIdentityLo;
                    *reinterpret_cast<uint64_t*>(blend + 96)  = 0;
                    *reinterpret_cast<uint64_t*>(blend + 120) = kQuatIdentityLo;
                    *reinterpret_cast<uint64_t*>(blend + 128) = 0;

                    // Disarm for this tick (interp_eval line 476 will re-arm cleanly with current pose)
                    *reinterpret_cast<uint8_t*>(blend + 0) = 0;

                    g_cnt_blend_suppressed.fetch_add(1, std::memory_order_relaxed);
                    return 0;
                }
            }
        }
    }
    return g_orig_blend_update(blend, net_pkt, eval_t_ptr);
}

// ============================================================================
// Hook 2: Fix B2 (sync+328 & pd_state reset) + Fix C retry on mp_traffic_sync_update
// ============================================================================
static uintptr_t __fastcall hk_sync_update(uintptr_t sync, uintptr_t out_pose, int64_t a3, uintptr_t cur_pose) {
    const bool enabled = g_fixes_enabled.load(std::memory_order_relaxed);

    // If user toggled fixes OFF via hotkey, flush any deferred collisions on the game thread
    if (!enabled && g_flush_deferred.exchange(false, std::memory_order_acq_rel)) {
        std::vector<uintptr_t> pending;
        {
            std::lock_guard<std::mutex> lk(g_defer_mtx);
            pending.reserve(g_deferred_syncs.size());
            for (const auto& kv : g_deferred_syncs) {
                pending.push_back(kv.first);
            }
            g_deferred_syncs.clear();
        }
        for (uintptr_t s : pending) {
            if ((*reinterpret_cast<const uint8_t*>(s + 320) & 7) == 7) {
                const uintptr_t body = *reinterpret_cast<const uintptr_t*>(s - 56);
                if (body) {
                    g_orig_set_collision_active(body, 1, 0);
                }
            }
        }
    }

    if (enabled && sync) {
        // Fix B2: on first frame after 1->2 (interp state == 0), reset stale sync+328 and pd_state
        if (*reinterpret_cast<const uint8_t*>(sync + 16) == 0 &&
            *reinterpret_cast<const uintptr_t*>(sync + 8) != 0) {
            const uintptr_t time_mgr = *reinterpret_cast<const uintptr_t*>(g_exe_base + rva::g_time_mgr_ptr);
            if (time_mgr) {
                const uint64_t now_us = *reinterpret_cast<const uint64_t*>(time_mgr + 2872);
                const uint64_t old_t  = *reinterpret_cast<const uint64_t*>(sync + 328);
                if (now_us > old_t + 50000ULL) {
                    *reinterpret_cast<uint64_t*>(sync + 328) = (now_us >= 16666ULL) ? (now_us - 16666ULL) : 0ULL;
                    std::memset(reinterpret_cast<void*>(sync + 352), 0, 32);
                    g_cnt_sync328_reset.fetch_add(1, std::memory_order_relaxed);
                }
            }
        }
    }

    const uintptr_t ret = g_orig_sync_update(sync, out_pose, a3, cur_pose);

    // Fix C v2 retry: verify overlap AFTER g_orig_sync_update has moved ai+40 to the new 4->2 position
    if (enabled && sync) {
        bool should_check = false;
        bool timed_out = false;
        bool was_blocked_before = false;
        const uint64_t now_ms = GetTickCount64();

        {
            std::lock_guard<std::mutex> lk(g_defer_mtx);
            auto it = g_deferred_syncs.find(sync);
            if (it != g_deferred_syncs.end()) {
                const uint8_t mask = *reinterpret_cast<const uint8_t*>(sync + 320);
                if ((mask & 7) != 7) {
                    // Vehicle went back to ghost/inactive state
                    g_deferred_syncs.erase(it);
                    g_cnt_col_cancelled.fetch_add(1, std::memory_order_relaxed);
                } else if (now_ms - it->second.start_ms >= kCollisionMaxDeferMs) {
                    g_deferred_syncs.erase(it);
                    timed_out = true;
                } else if (it->second.last_check_ms == 0 ||
                           (now_ms - it->second.last_check_ms >= kCollisionRetryIntervalMs)) {
                    it->second.last_check_ms = now_ms;
                    was_blocked_before = it->second.was_blocked;
                    should_check = true;
                }
            }
        }

        if (timed_out) {
            const uintptr_t body = *reinterpret_cast<const uintptr_t*>(sync - 56);
            if (body) {
                g_orig_set_collision_active(body, 1, 0);
            }
            g_cnt_col_restored_timeout.fetch_add(1, std::memory_order_relaxed);
        } else if (should_check) {
            const uintptr_t ai = sync - 584;
            if (!check_vehicle_overlap(ai)) {
                bool removed = false;
                {
                    std::lock_guard<std::mutex> lk(g_defer_mtx);
                    removed = (g_deferred_syncs.erase(sync) > 0);
                }
                if (removed) {
                    const uintptr_t body = *reinterpret_cast<const uintptr_t*>(sync - 56);
                    if (body && ((*reinterpret_cast<const uint8_t*>(sync + 320) & 7) == 7)) {
                        g_orig_set_collision_active(body, 1, 0);
                    }
                    if (was_blocked_before) {
                        g_cnt_col_restored_clear.fetch_add(1, std::memory_order_relaxed);
                    } else {
                        g_cnt_col_fast_clear.fetch_add(1, std::memory_order_relaxed);
                    }
                }
            } else if (!was_blocked_before) {
                // First time an actual overlap is caught at the new post-snap position!
                std::lock_guard<std::mutex> lk(g_defer_mtx);
                auto it = g_deferred_syncs.find(sync);
                if (it != g_deferred_syncs.end() && !it->second.was_blocked) {
                    it->second.was_blocked = true;
                    g_cnt_col_deferred.fetch_add(1, std::memory_order_relaxed);
                }
            }
        }
    }

    maybe_log_periodic_stats();
    return ret;
}

// ============================================================================
// Hook 3 & 4: Fix C (collision_guard_v2) on mp_traffic_on_sync_mask_change + mp_traffic_set_collision_active
// ============================================================================
static char __fastcall hk_on_sync_mask_change(uintptr_t sync, char old_mask) {
    uintptr_t suppressed_body = 0;

    if (g_fixes_enabled.load(std::memory_order_relaxed) && sync) {
        const uint8_t cur_mask = *reinterpret_cast<const uint8_t*>(sync + 320);
        const bool was_active = (static_cast<uint8_t>(old_mask) & 7) == 7;
        const bool now_active = (cur_mask & 7) == 7;

        if (!now_active) {
            // Leaving active collision state -> cancel any pending defer
            remove_deferred_sync(sync);
        } else if (!was_active && now_active) {
            // Fix C v2: mp_traffic_on_sync_mask_change enables collision BEFORE mp_traffic_interp_snap
            // and mp_traffic_sync_update move the vehicle to its new 4->2 position. Always defer collision
            // by 1 tick so hk_sync_update checks overlap at the actual post-snap position (16ms if clear).
            const uintptr_t body = *reinterpret_cast<const uintptr_t*>(sync - 56);
            if (body) {
                suppressed_body = body;
                g_suppress_body = body;
                const uint64_t now_ms = GetTickCount64();
                {
                    std::lock_guard<std::mutex> lk(g_defer_mtx);
                    g_deferred_syncs[sync] = DeferredEntry{now_ms, 0, false};
                }
            }
        }
    }

    const char ret = g_orig_on_sync_mask_change(sync, old_mask);

    if (suppressed_body) {
        g_suppress_body = 0;
    }
    return ret;
}

static char __fastcall hk_set_collision_active(uintptr_t body, char enable, char a3) {
    if (enable != 0 && body != 0 && body == g_suppress_body) {
        // Defer enabling collision until overlap clears (retried in hk_sync_update)
        return 0;
    }
    return g_orig_set_collision_active(body, enable, a3);
}

// ============================================================================
// Hook 5 & 6: Despawn cleanup on mp_traffic_net_detach_4430 / mp_traffic_net_detach_4480
// ============================================================================
static int64_t __fastcall hk_net_detach_primary(uintptr_t net_obj) {
    if (net_obj) {
        const uintptr_t ai = *reinterpret_cast<const uintptr_t*>(net_obj + 792);
        if (ai) {
            remove_deferred_sync(ai + 584);
        }
    }
    return g_orig_net_detach_primary(net_obj);
}

static void __fastcall hk_net_detach_secondary(uintptr_t net_obj, int16_t a2) {
    if (net_obj) {
        const uintptr_t ai = *reinterpret_cast<const uintptr_t*>(net_obj + 792);
        if (ai) {
            remove_deferred_sync(ai + 584);
        }
    }
    g_orig_net_detach_secondary(net_obj, a2);
}

// ============================================================================
// Hook 7: Diagnostic counter for mp_traffic_recreate_tasks_2to1
// ============================================================================
static void __fastcall hk_recreate_tasks_2to1(uintptr_t ai, uintptr_t out_lane_pair) {
    g_orig_recreate_tasks_2to1(ai, out_lane_pair);
    if (out_lane_pair && *reinterpret_cast<const uintptr_t*>(out_lane_pair) == 0) {
        g_cnt_lane2to1_fallback.fetch_add(1, std::memory_order_relaxed);
    }
}

// ============================================================================
// Hook 8: Fix D (Bug #4) on mp_traffic_on_owner_change_ai (2->1 stale lane snap)
// ============================================================================
static float dist_xz_placement(const Placement32& a, const Placement32& b) {
    float ax, az, bx, bz;
    int16_t atx, atz, btx, btz;
    std::memcpy(&ax,  a.data + 0,  sizeof(float));
    std::memcpy(&az,  a.data + 8,  sizeof(float));
    std::memcpy(&atx, a.data + 12, sizeof(int16_t));
    std::memcpy(&atz, a.data + 14, sizeof(int16_t));
    std::memcpy(&bx,  b.data + 0,  sizeof(float));
    std::memcpy(&bz,  b.data + 8,  sizeof(float));
    std::memcpy(&btx, b.data + 12, sizeof(int16_t));
    std::memcpy(&btz, b.data + 14, sizeof(int16_t));

    const float dx = (ax - bx) + static_cast<float>(atx - btx) * 512.0f;
    const float dz = (az - bz) + static_cast<float>(atz - btz) * 512.0f;
    return std::sqrt(dx * dx + dz * dz);
}

static int64_t __fastcall hk_on_owner_change_ai(uintptr_t ai, int16_t new_owner, char is_now_local) {
    if (g_fixes_enabled.load(std::memory_order_relaxed) &&
        is_now_local != 0 && ai != 0 && g_fn_eval_lane_pose != nullptr) {
        const uintptr_t lane  = *reinterpret_cast<const uintptr_t*>(ai + 136);
        const uintptr_t actor = *reinterpret_cast<const uintptr_t*>(ai + 568);
        if (lane && actor) {
            using fn_is_valid_t = uint8_t (__fastcall*)(uintptr_t);
            const auto lane_vtable = *reinterpret_cast<const uintptr_t* const*>(lane);
            const auto is_valid = reinterpret_cast<fn_is_valid_t>(lane_vtable[2]); // +16
            if (is_valid && is_valid(lane) != 0) {
                const float lane_len = *reinterpret_cast<const float*>(lane + 112);
                const uintptr_t phys = *reinterpret_cast<const uintptr_t*>(actor + 32);
                if (phys && lane_len > 1.0f && lane_len < 10000.0f) {
                    using fn_get_pose_t = void (__fastcall*)(uintptr_t, void*);
                    const auto phys_vtable = *reinterpret_cast<const uintptr_t* const*>(phys);
                    const auto get_pose = reinterpret_cast<fn_get_pose_t>(phys_vtable[38]); // +304
                    if (get_pose) {
                        Placement32 cur_pose{};
                        get_pose(phys, &cur_pose);

                        const float lat_off = *reinterpret_cast<const float*>(actor + 0x2B4);
                        float cur_dist = *reinterpret_cast<const float*>(ai + 144);
                        if (cur_dist < 0.0f) cur_dist = 0.0f;
                        if (cur_dist > lane_len) cur_dist = lane_len;

                        Placement32 stale_pose{};
                        g_fn_eval_lane_pose(lane, &stale_pose, cur_dist, lat_off);
                        const float d_stale = dist_xz_placement(cur_pose, stale_pose);

                        if (d_stale > 2.5f) {
                            // Ternary search along [0, lane_len] for closest projection to cur_pose
                            float lo = 0.0f;
                            float hi = lane_len;
                            for (int iter = 0; iter < 14; ++iter) {
                                const float m1 = lo + (hi - lo) * (1.0f / 3.0f);
                                const float m2 = hi - (hi - lo) * (1.0f / 3.0f);
                                Placement32 p1{}, p2{};
                                g_fn_eval_lane_pose(lane, &p1, m1, lat_off);
                                g_fn_eval_lane_pose(lane, &p2, m2, lat_off);
                                if (dist_xz_placement(cur_pose, p1) < dist_xz_placement(cur_pose, p2)) {
                                    hi = m2;
                                } else {
                                    lo = m1;
                                }
                            }
                            const float best_d = 0.5f * (lo + hi);
                            Placement32 best_pose{};
                            g_fn_eval_lane_pose(lane, &best_pose, best_d, lat_off);
                            const float d_best = dist_xz_placement(cur_pose, best_pose);

                            if (d_best + 1.5f < d_stale) {
                                *reinterpret_cast<float*>(ai + 144) = best_d;
                                g_cnt_takeover_dist_fixed.fetch_add(1, std::memory_order_relaxed);
                            }
                        }
                    }
                }
            }
        }
    }
    return g_orig_on_owner_change_ai(ai, new_owner, is_now_local);
}

// ============================================================================
// Log file setup next to DLL
// ============================================================================
static void open_log_file() {
    wchar_t path[MAX_PATH]{};
    if (GetModuleFileNameW(g_self_module, path, MAX_PATH) == 0) {
        return;
    }
    wchar_t* slash = wcsrchr(path, L'\\');
    if (slash) {
        wcscpy_s(slash + 1, MAX_PATH - static_cast<size_t>((slash + 1) - path), L"convoy_traffic_fix.log");
    } else {
        wcscpy_s(path, L"convoy_traffic_fix.log");
    }
    std::lock_guard<std::mutex> lk(g_log_mtx);
    _wfopen_s(&g_log_file, path, L"a");
}

static void close_log_file() {
    std::lock_guard<std::mutex> lk(g_log_mtx);
    if (g_log_file) {
        std::fclose(g_log_file);
        g_log_file = nullptr;
    }
}

// ============================================================================
// Runtime Hotkey Thread: Ctrl + F9 toggles all fixes ON / OFF cleanly
// ============================================================================
static void hotkey_thread_proc() {
    const DWORD my_pid = GetCurrentProcessId();
    bool prev_combo = false;

    while (!g_stop_hotkey_thread.load(std::memory_order_relaxed)) {
        Sleep(50);

        const HWND fg = GetForegroundWindow();
        DWORD fg_pid = 0;
        if (fg) {
            GetWindowThreadProcessId(fg, &fg_pid);
        }
        const bool focused = (fg_pid == my_pid);
        const bool ctrl_down = (GetAsyncKeyState(VK_CONTROL) & 0x8000) != 0;
        const bool f9_down   = (GetAsyncKeyState(VK_F9) & 0x8000) != 0;
        const bool combo     = focused && ctrl_down && f9_down;

        if (combo && !prev_combo) {
            const bool now_enabled = !g_fixes_enabled.load(std::memory_order_relaxed);
            g_fixes_enabled.store(now_enabled, std::memory_order_release);
            if (!now_enabled) {
                g_flush_deferred.store(true, std::memory_order_release);
            }
            log_msg(SCS_LOG_TYPE_message,
                    "hotkey Ctrl+F9: fixes %s (blend_suppressed=%llu sync328_reset=%llu col_deferred=%llu)",
                    now_enabled ? "ENABLED" : "DISABLED (vanilla mode)",
                    g_cnt_blend_suppressed.load(),
                    g_cnt_sync328_reset.load(),
                    g_cnt_col_deferred.load());
            if (now_enabled) {
                Beep(660, 100);
                Beep(880, 140);
            } else {
                Beep(440, 120);
                Beep(330, 160);
            }
        }
        prev_combo = combo;
    }
}

static bool verify_exe_fingerprint(uintptr_t base, uint32_t& out_tds, uint32_t& out_soi) {
    out_tds = 0;
    out_soi = 0;
    if (!base) return false;

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew > 0x1000) {
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + static_cast<uintptr_t>(dos->e_lfanew));
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }
    out_tds = nt->FileHeader.TimeDateStamp;
    out_soi = nt->OptionalHeader.SizeOfImage;
    return (out_tds == kExpectedTimeDateStamp) && (out_soi == kExpectedSizeOfImage);
}

// ============================================================================
// SCS Telemetry SDK Entry Points
// ============================================================================
extern "C" __declspec(dllexport)
scs_result_t scs_telemetry_init(const scs_u32_t version, const scs_telemetry_init_params_v100_t* const params) {
    if (version != SCS_TELEMETRY_VERSION_1_00 && version != SCS_TELEMETRY_VERSION_1_01) {
        return SCS_RESULT_unsupported;
    }
    if (params) {
        g_scs_log = params->common.log;
    }

    open_log_file();
    g_exe_base = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
    g_last_stats_ms.store(GetTickCount64());

    log_msg(SCS_LOG_TYPE_message, "init %s (ETS2 1.62.3.3) exe_base=0x%llX",
            CTF_STR(MOD_VERSION), static_cast<unsigned long long>(g_exe_base));

    uint32_t tds = 0, soi = 0;
    if (!verify_exe_fingerprint(g_exe_base, tds, soi)) {
        log_msg(SCS_LOG_TYPE_warning,
                "unsupported eurotrucks2.exe build (TimeDateStamp=0x%08X SizeOfImage=0x%08X, "
                "expected 0x%08X / 0x%08X) -> plugin disabled safely, game unaffected",
                tds, soi, kExpectedTimeDateStamp, kExpectedSizeOfImage);
        return SCS_RESULT_ok;
    }

    g_fn_check_overlap       = reinterpret_cast<fn_check_overlap_t>(g_exe_base + rva::check_overlap);
    g_fn_transform_local_pos = reinterpret_cast<fn_transform_local_pos_t>(g_exe_base + rva::transform_local_pos);
    g_fn_eval_lane_pose      = reinterpret_cast<fn_eval_lane_pose_t>(g_exe_base + rva::eval_lane_pose);

    bool ok = true;
    ok &= g_hooks.install(g_exe_base + rva::blend_update,
                          reinterpret_cast<void*>(&hk_blend_update),
                          kPrologue_blend_update, sizeof(kPrologue_blend_update),
                          reinterpret_cast<void**>(&g_orig_blend_update));
    ok &= g_hooks.install(g_exe_base + rva::sync_update,
                          reinterpret_cast<void*>(&hk_sync_update),
                          kPrologue_sync_update, sizeof(kPrologue_sync_update),
                          reinterpret_cast<void**>(&g_orig_sync_update));
    ok &= g_hooks.install(g_exe_base + rva::on_sync_mask_change,
                          reinterpret_cast<void*>(&hk_on_sync_mask_change),
                          kPrologue_on_sync_mask_change, sizeof(kPrologue_on_sync_mask_change),
                          reinterpret_cast<void**>(&g_orig_on_sync_mask_change));
    ok &= g_hooks.install(g_exe_base + rva::set_collision_active,
                          reinterpret_cast<void*>(&hk_set_collision_active),
                          kPrologue_set_collision_active, sizeof(kPrologue_set_collision_active),
                          reinterpret_cast<void**>(&g_orig_set_collision_active));
    ok &= g_hooks.install(g_exe_base + rva::net_detach_primary,
                          reinterpret_cast<void*>(&hk_net_detach_primary),
                          kPrologue_net_detach_primary, sizeof(kPrologue_net_detach_primary),
                          reinterpret_cast<void**>(&g_orig_net_detach_primary));
    ok &= g_hooks.install(g_exe_base + rva::net_detach_secondary,
                          reinterpret_cast<void*>(&hk_net_detach_secondary),
                          kPrologue_net_detach_secondary, sizeof(kPrologue_net_detach_secondary),
                          reinterpret_cast<void**>(&g_orig_net_detach_secondary));
    ok &= g_hooks.install(g_exe_base + rva::recreate_tasks_2to1,
                          reinterpret_cast<void*>(&hk_recreate_tasks_2to1),
                          kPrologue_recreate_tasks_2to1, sizeof(kPrologue_recreate_tasks_2to1),
                          reinterpret_cast<void**>(&g_orig_recreate_tasks_2to1));
    ok &= g_hooks.install(g_exe_base + rva::on_owner_change_ai,
                          reinterpret_cast<void*>(&hk_on_owner_change_ai),
                          kPrologue_on_owner_change_ai, sizeof(kPrologue_on_owner_change_ai),
                          reinterpret_cast<void**>(&g_orig_on_owner_change_ai));

    if (!ok) {
        log_msg(SCS_LOG_TYPE_error,
                "prologue mismatch (unsupported ETS2 build?) -> rolling back all hooks cleanly");
        g_hooks.uninstall_all();
        return SCS_RESULT_ok; // Do not abort game startup
    }

    g_hooks_active = true;
    g_stop_hotkey_thread.store(false);
    g_hotkey_thread = std::thread(hotkey_thread_proc);

    log_msg(SCS_LOG_TYPE_message,
            "all 8 hooks installed cleanly (fix_clean + sync328 + collision_guard_v2 + takeover_2to1_fix; Ctrl+F9 toggles ON/OFF)");
    return SCS_RESULT_ok;
}

extern "C" __declspec(dllexport)
void scs_telemetry_shutdown(void) {
    if (g_hooks_active) {
        g_stop_hotkey_thread.store(true);
        if (g_hotkey_thread.joinable()) {
            g_hotkey_thread.join();
        }

        log_msg(SCS_LOG_TYPE_message,
                "shutdown final stats: blend_suppressed=%llu sync328_reset=%llu takeover_dist_fixed=%llu "
                "col_fast=%llu col_deferred=%llu col_clear=%llu col_timeout=%llu col_cancel=%llu lane2to1=%llu",
                g_cnt_blend_suppressed.load(),
                g_cnt_sync328_reset.load(),
                g_cnt_takeover_dist_fixed.load(),
                g_cnt_col_fast_clear.load(),
                g_cnt_col_deferred.load(),
                g_cnt_col_restored_clear.load(),
                g_cnt_col_restored_timeout.load(),
                g_cnt_col_cancelled.load(),
                g_cnt_lane2to1_fallback.load());

        g_hooks.uninstall_all();
        g_hooks_active = false;
        {
            std::lock_guard<std::mutex> lk(g_defer_mtx);
            g_deferred_syncs.clear();
        }
    }
    close_log_file();
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        g_self_module = hinstDLL;
        DisableThreadLibraryCalls(hinstDLL);
    }
    return TRUE;
}
