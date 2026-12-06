#include "driver.h"

namespace drv {

namespace {
constexpr DWORD kMapProcess  = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS);
constexpr DWORD kReadMem     = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS);
constexpr DWORD kWriteMem    = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS);
constexpr DWORD kAllocMem    = CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS);
constexpr DWORD kCreateThread= CTL_CODE(FILE_DEVICE_UNKNOWN, 0x806, METHOD_BUFFERED, FILE_ANY_ACCESS);
}

bool Driver::open() {
    close();
    HANDLE h = CreateFileW(L"\\\\.\\RobRunDriver", GENERIC_READ | GENERIC_WRITE,
                           0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    h_ = h;
    return true;
}

void Driver::close() {
    if (ok()) CloseHandle(h_);
    h_ = nullptr;
}

bool Driver::map(uint32_t pid) {
    if (!ok()) return false;
    MapReq req{};
    req.pid = pid;
    DWORD ret = 0;
    if (!DeviceIoControl(h_, kMapProcess, &req, sizeof(req), &req, sizeof(req), &ret, nullptr))
        return false;
    return req.success != 0;
}

bool Driver::read(uint64_t addr, void* out, size_t n) {
    if (!ok() || !out || n == 0) return false;
    if (n > 0x1000) return false;
    MemReq req{};
    req.address = addr;
    req.size = static_cast<uint32_t>(n);
    DWORD ret = 0;
    if (!DeviceIoControl(h_, kReadMem, &req, sizeof(req), &req, sizeof(req), &ret, nullptr))
        return false;
    if (!req.success || req.size < n) return false;
    memcpy(out, req.data, n);
    return true;
}

bool Driver::write(uint64_t addr, const void* in, size_t n) {
    if (!ok() || !in || n == 0 || n > 0x1000) return false;
    MemReq req{};
    req.address = addr;
    req.size = static_cast<uint32_t>(n);
    memcpy(req.data, in, n);
    DWORD ret = 0;
    if (!DeviceIoControl(h_, kWriteMem, &req, sizeof(req), &req, sizeof(req), &ret, nullptr))
        return false;
    return req.success != 0;
}

bool Driver::alloc(size_t n, uint64_t& addr) {
    if (!ok() || n == 0) return false;
    AllocReq req{};
    req.size = static_cast<uint32_t>(n);
    DWORD ret = 0;
    if (!DeviceIoControl(h_, kAllocMem, &req, sizeof(req), &req, sizeof(req), &ret, nullptr))
        return false;
    if (!req.success) return false;
    addr = req.address;
    return true;
}

bool Driver::thread(uint64_t start, uint64_t param) {
    if (!ok() || start == 0) return false;
    ThreadReq req{};
    req.address = start;
    req.parameter = param;
    DWORD ret = 0;
    if (!DeviceIoControl(h_, kCreateThread, &req, sizeof(req), &req, sizeof(req), &ret, nullptr))
        return false;
    return req.success != 0;
}

} // namespace drv
