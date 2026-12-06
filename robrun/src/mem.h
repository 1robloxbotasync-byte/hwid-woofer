#pragma once
#include <windows.h>
#include <tlhelp32.h>
#include <cstdint>
#include <cstddef>

#include "driver.h"

namespace mem {

struct ModuleInfo {
    uintptr_t base = 0;
    size_t    size = 0;
};

// Read-only view of another process. Every read fails closed: a failed or
// short read returns false and leaves the caller's buffer untouched.
class Process {
public:
    Process() = default;
    Process(const Process&) = delete;
    Process& operator=(const Process&) = delete;
    ~Process() { detach(); }

    bool attach(const wchar_t* exe_name);
    void detach();
    bool alive() const;
    DWORD pid() const { return pid_; }
    HANDLE handle() const { return h_; }
    ModuleInfo module(const wchar_t* name) const;

    void set_driver(drv::Driver* d) { driver_ = d; }

    bool read(uintptr_t addr, void* out, size_t n) const {
        if (addr < 0x10000) return false;
        if (driver_ && driver_->ok()) return driver_->read(addr, out, n);
        if (!h_) return false;
        SIZE_T got = 0;
        if (!ReadProcessMemory(h_, reinterpret_cast<LPCVOID>(addr), out, n, &got)) return false;
        return got == n;
    }

    template <typename T>
    bool read(uintptr_t addr, T& out) const { return read(addr, &out, sizeof(T)); }

    template <typename T>
    T read_or(uintptr_t addr, T fallback) const {
        T v{};
        return read(addr, v) ? v : fallback;
    }

    uintptr_t read_ptr(uintptr_t addr) const { return read_or<uintptr_t>(addr, 0); }

private:
    HANDLE h_ = nullptr;
    DWORD  pid_ = 0;
    drv::Driver* driver_ = nullptr;
};

} // namespace mem
