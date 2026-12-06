#pragma once

#include <windows.h>

#include <string>

namespace byovd {

/*
 * Loads a signed vulnerable driver and uses its kernel primitive to clear
 * g_CiOptions, which is what makes Windows stop rejecting our locally signed
 * image once test signing is off. The patch lives in memory only, so it has
 * to run again after every boot - the boot task does exactly that.
 *
 * Nothing here ships a vulnerable driver. The user supplies one, because a
 * blocklisted image is theirs to choose and ours to drive.
 */
struct Config {
    std::wstring kdu;        // absolute path to kdu.exe
    std::wstring provider;   // KDU provider id
    std::wstring vulnerable; // absolute path to the vulnerable driver, may be empty
    std::wstring arguments;  // KDU argument template
    bool found = false;
    std::wstring missing;    // what is absent, named for the log
};

Config Load(const std::wstring& exeDirectory);

// Runs the configured KDU invocation. False with a reason when the files are
// absent or KDU reports failure.
bool Disable(const Config& config, std::wstring& error);

} // namespace byovd
