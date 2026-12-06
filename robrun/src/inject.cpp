#include "inject.h"
#include <windows.h>
#include <wchar.h>

namespace {

typedef LONG(NTAPI* NtQueryInformationProcessFn)(HANDLE, ULONG, PVOID, ULONG, PULONG);

struct ProcessBasicInfo {
    ULONG_PTR ExitStatus;
    ULONG_PTR PebBaseAddress;
    ULONG_PTR AffinityMask;
    ULONG_PTR BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
};

uintptr_t peb_of(HANDLE h) {
    if (!h) return 0;
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return 0;
    auto fn = reinterpret_cast<NtQueryInformationProcessFn>(
        GetProcAddress(ntdll, "NtQueryInformationProcess"));
    if (!fn) return 0;
    ProcessBasicInfo pbi{};
    ULONG len = 0;
    if (fn(h, 0, &pbi, sizeof(pbi), &len) < 0) return 0;
    return pbi.PebBaseAddress;
}

// LDR_DATA_TABLE_ENTRY (x64): InLoadOrderLinks 0x00, DllBase 0x30, BaseDllName 0x58
constexpr uintptr_t kPebLdr      = 0x18;
constexpr uintptr_t kLdrHead     = 0x10;
constexpr uintptr_t kEntryBase   = 0x30;
constexpr uintptr_t kEntryName   = 0x58;

} // namespace

namespace inject {

uintptr_t remote_module(mem::Process& proc, const wchar_t* name) {
    const uintptr_t peb = peb_of(proc.handle());
    if (!peb) return 0;

    const uintptr_t ldr = proc.read_or<uintptr_t>(peb + kPebLdr, 0);
    if (!ldr) return 0;

    const uintptr_t head = ldr + kLdrHead;
    uintptr_t cur = proc.read_or<uintptr_t>(head, 0);

    for (int i = 0; i < 512 && cur && cur != head; ++i) {
        const uintptr_t base = proc.read_or<uintptr_t>(cur + kEntryBase, 0);
        const uint16_t name_len = proc.read_or<uint16_t>(cur + kEntryName, 0);
        const uintptr_t name_buf = proc.read_or<uintptr_t>(cur + kEntryName + 8, 0);

        if (base && name_len > 1 && name_len < 240 && name_buf) {
            wchar_t wname[128]{};
            proc.read(name_buf, wname, name_len);
            wname[name_len / 2] = L'\0';
            if (_wcsicmp(wname, name) == 0) return base;
        }
        cur = proc.read_or<uintptr_t>(cur, 0);
    }
    return 0;
}

bool remote_load_library(mem::Process& proc, drv::Driver& drv, const std::wstring& dll_path) {
    if (!drv.ok() || dll_path.empty()) return false;

    const uintptr_t k32_remote = remote_module(proc, L"kernel32.dll");
    if (!k32_remote) return false;

    HMODULE k32_local = GetModuleHandleW(L"kernel32.dll");
    if (!k32_local) return false;
    const FARPROC ll = GetProcAddress(k32_local, "LoadLibraryW");
    if (!ll) return false;

    const uintptr_t target = k32_remote +
        (reinterpret_cast<uintptr_t>(ll) - reinterpret_cast<uintptr_t>(k32_local));

    const size_t bytes = (dll_path.size() + 1) * sizeof(wchar_t);
    uint64_t remote_buf = 0;
    if (!drv.alloc(bytes, remote_buf)) return false;
    if (!drv.write(remote_buf, dll_path.c_str(), bytes)) return false;

    return drv.thread(target, remote_buf);
}

} // namespace inject
