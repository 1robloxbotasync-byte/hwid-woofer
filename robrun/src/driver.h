#pragma once
#include <windows.h>
#include <cstdint>

// Kernel-side mapper. When the driver is loaded, reads go through the mapped
// view of the target process instead of ReadProcessMemory, so a protected
// handle is not required.
namespace drv {

struct MapReq    { uint32_t pid; uint64_t image_base; uint32_t success; };
struct MemReq    { uint64_t address; uint32_t size; uint32_t success; uint8_t data[0x1000]; };
struct AllocReq  { uint32_t size; uint64_t address; uint32_t success; };
struct ThreadReq { uint64_t address; uint64_t parameter; uint64_t thread_handle; uint32_t success; };

class Driver {
public:
    Driver() = default;
    Driver(const Driver&) = delete;
    Driver& operator=(const Driver&) = delete;
    ~Driver() { close(); }

    bool open();
    void close();
    bool ok() const { return h_ != nullptr && h_ != INVALID_HANDLE_VALUE; }

    bool map(uint32_t pid);
    bool read(uint64_t addr, void* out, size_t n);
    bool write(uint64_t addr, const void* in, size_t n);
    bool alloc(size_t n, uint64_t& addr);
    bool thread(uint64_t start, uint64_t param);

private:
    HANDLE h_ = nullptr;
};

} // namespace drv
