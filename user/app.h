#pragma once

#include <windows.h>

#include <cstdint>
#include <string>
#include <vector>

#include "../shared/version.h"

namespace app {

/* Same string the resource scripts stamp into every image. */
inline constexpr wchar_t kVersion[] = HWID_VERSION_WIDE;

enum class Mode {
    None,
    Spoof,
    /* Applied now, reverted automatically after one boot. */
    Temp,
    Reapply,
    Restore,
    Verify,
    Status,
    Unload,
    Install,
    Uninstall
};

struct Options {
    Mode mode = Mode::None;
    bool dryRun = false;
    bool noDriver = false;
    bool noRegistry = false;
    bool noNetwork = false;
    bool noTask = false;
    bool noRestart = false;
    bool keepProfile = false;
    bool perma = false;
    bool verbose = false;
    /* Explicit ask before real values are printed in clear. */
    bool reveal = false;
    /* Arm the service and its config without starting it (next-boot arming). */
    bool stage = false;
    /* Clear driver signature enforcement through a signed vulnerable driver
       instead of enabling test signing. See byovd.h. */
    bool byovd = false;
    /* User-mode identity only - the default for every applying mode. No
       kernel service, so a kernel anti-cheat has no driver of ours to
       enumerate. Disk and volume serials need the filter and are skipped;
       the SMBIOS table still changes through the mssmbios registry copy. */
    bool gameSafe = false;
    /* Opt back in to the filter-backed disk and volume spoofs. Those are
       the only surfaces a game with a kernel anti-cheat will refuse, so
       this is an explicit request, never a default. */
    bool kernel = false;
    /* Set when this restore is the one temp mode scheduled for the next boot. */
    bool tempRestore = false;
    uint64_t seed = 0;
    std::wstring profilePath;
    std::wstring driverPath;
};

// Fills the paths that depend on where the exe lives. Safe to call twice.
void ApplyDefaults(Options& options);

// Rewrites an options set for the applying modes: user-mode identity unless
// --kernel was asked for. Must run after the mode and flags are known, so the
// CLI calls it from ParseArgs and the GUI calls it once it has built its set.
void ApplyModeDefaults(Options& options);

bool ParseArgs(int argc, wchar_t** argv, Options& options, std::wstring& error);
/* Decimal or 0x-prefixed hex; rejects zero and trailing garbage. */
bool ParseSeed(const std::wstring& text, uint64_t& seed);
void PrintUsage();

// Modes that must run elevated: driver, registry, network.
bool NeedsElevation(const Options& options);

// One mode per call, same behaviour as the CLI. Returns 0 on success.
int Run(const Options& options);

// True when a profile exists next to the exe.
bool ProfileExists(const Options& options);

/*
 * Named failures from the last Run(): "driver install", "registry", and so
 * on. The GUI shows these instead of a generic "see the log". Empty means
 * the last run had nothing to report.
 */
const std::vector<std::wstring>& LastIssues();

/*
 * What this machine will accept right now. Kernel surfaces need an image the
 * boot policy trusts; under Secure Boot that means a Microsoft signature and
 * nothing else. The tool reports this and adjusts its plan - it never edits
 * boot configuration to force a load.
 */
struct KernelGate {
    bool secureBoot = false;
    bool testSigning = false;
    bool hvci = false;
    bool signerValid = false;
    bool signerMicrosoft = false;
    bool serviceRunning = false;
    bool canStart = false;
    std::wstring signer;    // signing certificate, one line
    std::wstring authority; // chain root, one line
    std::wstring summary;   // short badge text: "KERNEL: ..."
    std::wstring blocker;   // why canStart is false, empty otherwise
    std::wstring tag;       // two or three words for status strips
};

KernelGate InspectKernel(const std::wstring& driverPath);

} // namespace app
