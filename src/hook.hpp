#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdint>
#include <cstring>
#include <vector>

namespace ctf {

struct InlineHook {
    uintptr_t target = 0;
    size_t steal_len = 0;
    uint8_t orig_bytes[32]{};
    void* trampoline = nullptr;
    bool installed = false;
};

class HookManager {
public:
    bool install(uintptr_t target,
                 void* detour,
                 const uint8_t* expected_prologue,
                 size_t steal_len,
                 void** out_original) {
        if (!target || !detour || !expected_prologue || steal_len < 14 || steal_len > 32) {
            return false;
        }
        if (std::memcmp(reinterpret_cast<const void*>(target), expected_prologue, steal_len) != 0) {
            return false;
        }

        // Allocate executable trampoline: [stolen bytes] + [FF 25 00 00 00 00 <target + steal_len>]
        const size_t tramp_size = steal_len + 14;
        void* tramp = VirtualAlloc(nullptr, tramp_size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!tramp) {
            return false;
        }

        uint8_t* t = reinterpret_cast<uint8_t*>(tramp);
        std::memcpy(t, reinterpret_cast<const void*>(target), steal_len);
        write_abs_jmp(t + steal_len, target + steal_len);
        FlushInstructionCache(GetCurrentProcess(), tramp, tramp_size);

        DWORD old_prot = 0;
        if (!VirtualProtect(reinterpret_cast<void*>(target), steal_len, PAGE_EXECUTE_READWRITE, &old_prot)) {
            VirtualFree(tramp, 0, MEM_RELEASE);
            return false;
        }

        InlineHook hk{};
        hk.target = target;
        hk.steal_len = steal_len;
        std::memcpy(hk.orig_bytes, reinterpret_cast<const void*>(target), steal_len);
        hk.trampoline = tramp;
        hk.installed = true;

        write_abs_jmp(reinterpret_cast<uint8_t*>(target), reinterpret_cast<uintptr_t>(detour));
        if (steal_len > 14) {
            std::memset(reinterpret_cast<uint8_t*>(target) + 14, 0x90, steal_len - 14);
        }

        DWORD dummy = 0;
        VirtualProtect(reinterpret_cast<void*>(target), steal_len, old_prot, &dummy);
        FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<void*>(target), steal_len);

        hooks_.push_back(hk);
        if (out_original) {
            *out_original = tramp;
        }
        return true;
    }

    void uninstall_all() {
        for (auto it = hooks_.rbegin(); it != hooks_.rend(); ++it) {
            if (!it->installed) continue;
            DWORD old_prot = 0;
            if (VirtualProtect(reinterpret_cast<void*>(it->target), it->steal_len, PAGE_EXECUTE_READWRITE, &old_prot)) {
                std::memcpy(reinterpret_cast<void*>(it->target), it->orig_bytes, it->steal_len);
                DWORD dummy = 0;
                VirtualProtect(reinterpret_cast<void*>(it->target), it->steal_len, old_prot, &dummy);
                FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<void*>(it->target), it->steal_len);
            }
            if (it->trampoline) {
                VirtualFree(it->trampoline, 0, MEM_RELEASE);
                it->trampoline = nullptr;
            }
            it->installed = false;
        }
        hooks_.clear();
    }

private:
    static void write_abs_jmp(uint8_t* dst, uintptr_t addr) {
        dst[0] = 0xFF;
        dst[1] = 0x25;
        dst[2] = 0x00;
        dst[3] = 0x00;
        dst[4] = 0x00;
        dst[5] = 0x00;
        std::memcpy(dst + 6, &addr, sizeof(addr));
    }

    std::vector<InlineHook> hooks_;
};

} // namespace ctf
