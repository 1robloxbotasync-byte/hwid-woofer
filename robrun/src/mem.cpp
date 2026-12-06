#include "mem.h"
#include <wchar.h>

namespace mem {

bool Process::attach(const wchar_t* exe_name) {
    detach();
    if (!exe_name) return false;

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, exe_name) == 0) { pid = pe.th32ProcessID; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    if (pid == 0) return false;

    // Minimal rights: enough to read memory, not enough to write or inject.
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!h) return false;

    h_ = h;
    pid_ = pid;
    return true;
}

void Process::detach() {
    if (h_) { CloseHandle(h_); h_ = nullptr; }
    pid_ = 0;
}

bool Process::alive() const {
    if (!h_) return false;
    DWORD code = 0;
    if (!GetExitCodeProcess(h_, &code)) return false;
    return code == STILL_ACTIVE;
}

ModuleInfo Process::module(const wchar_t* name) const {
    ModuleInfo out{};
    if (!h_ || !name) return out;

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid_);
    if (snap == INVALID_HANDLE_VALUE) return out;

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            if (_wcsicmp(me.szModule, name) == 0) {
                out.base = reinterpret_cast<uintptr_t>(me.modBaseAddr);
                out.size = me.modBaseSize;
                break;
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return out;
}

} // namespace mem
