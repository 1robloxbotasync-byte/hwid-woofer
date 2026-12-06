#pragma once
#include <string>
#include "mem.h"
#include "driver.h"

namespace inject {
// Walks the target PEB and returns the base of a loaded module, or 0.
uintptr_t remote_module(mem::Process& proc, const wchar_t* name);

// Allocates the path in the target, then starts LoadLibraryW there through the
// driver's thread IOCTL. No handle-based injection API is used.
bool remote_load_library(mem::Process& proc, drv::Driver& drv, const std::wstring& dll_path);
}
