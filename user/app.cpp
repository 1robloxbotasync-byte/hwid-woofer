#include "byovd.h"
#include "driver_client.h"
#include "identity.h"
#include "network.h"
#include "registry.h"
#include "smbios.h"
#include "util.h"
#include "verify.h"

#include "../shared/hwid_ioctl.h"

#include <winioctl.h>

#include <algorithm>
#include <cstdio>
#include <string>
#include <vector>

#include "app.h"

namespace app {

namespace {

std::vector<std::wstring> g_lastIssues;

std::wstring OnOff(bool value)
{
    return value ? L"on" : L"off";
}

} // namespace

void PrintUsage()
{
    util::Log(util::Level::Info, L"hwidspoof " + std::wstring(kVersion));
    util::Log(util::Level::Info, L"");
    util::Log(util::Level::Info, L"  hwidspoof --spoof [--seed <hex>] [flags]");
    util::Log(util::Level::Info, L"      Generate a new identity, load the driver, apply it.");
    util::Log(util::Level::Info, L"  hwidspoof --temp [--seed <hex>] [flags]");
    util::Log(util::Level::Info, L"      Temporary identity: applied now, reverted at the next boot.");
    util::Log(util::Level::Info, L"  hwidspoof --reapply");
    util::Log(util::Level::Info, L"      Re-apply the stored profile (after reboot / driver reload).");
    util::Log(util::Level::Info, L"  hwidspoof --verify");
    util::Log(util::Level::Info, L"      Compare live values against the stored profile.");
    util::Log(util::Level::Info, L"  hwidspoof --restore");
    util::Log(util::Level::Info, L"      Clear driver config, restore registry and MACs.");
    util::Log(util::Level::Info, L"  hwidspoof --status");
    util::Log(util::Level::Info, L"      Platform, SMBIOS table, boot task and driver state.");
    util::Log(util::Level::Info, L"  hwidspoof --unload");
    util::Log(util::Level::Info, L"      Stop and delete the kernel service.");
    util::Log(util::Level::Info, L"  hwidspoof --install [--seed <hex>]");
    util::Log(util::Level::Info, L"      Perma mode: new identity, driver as AUTO_START when the");
    util::Log(util::Level::Info, L"      boot policy allows it, plus a SYSTEM boot task, so the");
    util::Log(util::Level::Info, L"      identity is reapplied at every boot either way.");
    util::Log(util::Level::Info, L"  hwidspoof --uninstall");
    util::Log(util::Level::Info, L"      Restore everything, delete the stored config, remove the service.");
    util::Log(util::Level::Info, L"");
    util::Log(util::Level::Info, L"  --perma          same as --install but against an existing profile");
    util::Log(util::Level::Info, L"  --dry-run        print the plan, change nothing");
    util::Log(util::Level::Info, L"  --no-driver      skip driver install and disk/volume patches");
    util::Log(util::Level::Info, L"  --no-registry    skip registry and SMBIOS table writes");
    util::Log(util::Level::Info, L"  --no-network     skip MAC overrides");
    util::Log(util::Level::Info, L"  --no-task        do not register the boot reapply task");
    util::Log(util::Level::Info, L"  --no-restart     do not cycle adapters after MAC change");
    util::Log(util::Level::Info, L"  --gamesafe       the default, stated out loud: user-mode identity");
    util::Log(util::Level::Info, L"                   only, no kernel service, so a kernel anti-cheat has");
    util::Log(util::Level::Info, L"                   nothing of ours to find. Temp and perma both.");
    util::Log(util::Level::Info, L"  --kernel         opt in to the filter-backed disk and volume");
    util::Log(util::Level::Info, L"                   serials. That filter is what a kernel anti-cheat");
    util::Log(util::Level::Info, L"                   refuses, so games stop working while it is live.");
    util::Log(util::Level::Info, L"  --keep-profile   reuse the existing profile instead of regenerating");
    util::Log(util::Level::Info, L"  --stage          perma: write the service and its config for the");
    util::Log(util::Level::Info, L"                   next boot instead of starting the driver now");
    util::Log(util::Level::Info, L"  --reveal         print real values in clear instead of masking them");
    util::Log(util::Level::Info, L"                   (the log then holds this machine's true identifiers)");
    util::Log(util::Level::Info, L"  --profile <path> profile path (default: profile.ini next to the exe)");
    util::Log(util::Level::Info, L"  --driver <path>  driver path (default: storhlp.sys next to the exe)");
    util::Log(util::Level::Info, L"  -v, --verbose    log every step");
}

bool NeedsElevation(const Options& options)
{
    if (options.dryRun) {
        return false;
    }
    switch (options.mode) {
    case Mode::Spoof:
    case Mode::Temp:
    case Mode::Reapply:
    case Mode::Install:
        return true;
    case Mode::Restore:
    case Mode::Unload:
    case Mode::Uninstall:
        return !options.dryRun;
    default:
        return false;
    }
}

bool ParseSeed(const std::wstring& text, uint64_t& seed)
{
    const std::string narrow = util::ToUtf8(text);
    int base = 10;
    size_t offset = 0;
    if (narrow.size() > 2 && narrow[0] == '0' && (narrow[1] == 'x' || narrow[1] == 'X')) {
        base = 16;
        offset = 2;
    }
    if (narrow.size() <= offset) {
        return false;
    }
    try {
        size_t consumed = 0;
        const unsigned long long value =
            std::stoull(narrow.substr(offset), &consumed, base);
        if (consumed != narrow.size() - offset) {
            return false;
        }
        seed = static_cast<uint64_t>(value);
        return seed != 0;
    } catch (...) {
        return false;
    }
}

bool ParseArgs(int argc, wchar_t** argv, Options& options, std::wstring& error)
{
    int modeCount = 0;
    const auto setMode = [&](Mode mode) {
        options.mode = mode;
        modeCount++;
    };

    for (int index = 1; index < argc; index++) {
        const std::wstring arg = argv[index];
        const auto next = [&](const wchar_t* what) -> const wchar_t* {
            if (index + 1 >= argc) {
                error = std::wstring(L"Missing value for ") + what;
                return nullptr;
            }
            return argv[++index];
        };

        if (arg == L"--spoof") {
            setMode(Mode::Spoof);
        } else if (arg == L"--temp") {
            setMode(Mode::Temp);
        } else if (arg == L"--temp-restore") {
            options.tempRestore = true;
        } else if (arg == L"--reapply") {
            setMode(Mode::Reapply);
        } else if (arg == L"--restore") {
            setMode(Mode::Restore);
        } else if (arg == L"--verify") {
            setMode(Mode::Verify);
        } else if (arg == L"--status") {
            setMode(Mode::Status);
        } else if (arg == L"--unload") {
            setMode(Mode::Unload);
        } else if (arg == L"--install") {
            setMode(Mode::Install);
        } else if (arg == L"--uninstall") {
            setMode(Mode::Uninstall);
        } else if (arg == L"--perma") {
            options.perma = true;
        } else if (arg == L"--dry-run") {
            options.dryRun = true;
        } else if (arg == L"--no-driver") {
            options.noDriver = true;
        } else if (arg == L"--no-registry") {
            options.noRegistry = true;
        } else if (arg == L"--no-network") {
            options.noNetwork = true;
        } else if (arg == L"--no-task") {
            options.noTask = true;
        } else if (arg == L"--no-restart") {
            options.noRestart = true;
        } else if (arg == L"--keep-profile") {
            options.keepProfile = true;
        } else if (arg == L"--stage") {
            options.stage = true;
        } else if (arg == L"--byovd") {
            options.byovd = true;
        } else if (arg == L"--gamesafe") {
            options.gameSafe = true;
        } else if (arg == L"--kernel") {
            options.kernel = true;
        } else if (arg == L"--reveal") {
            options.reveal = true;
        } else if (arg == L"-v" || arg == L"--verbose") {
            options.verbose = true;
        } else if (arg == L"--seed") {
            const wchar_t* value = next(L"--seed");
            if (value == nullptr) {
                return false;
            }
            if (!ParseSeed(value, options.seed)) {
                error = L"--seed must be a non-zero decimal or 0x-prefixed hex value";
                return false;
            }
        } else if (arg == L"--profile") {
            const wchar_t* value = next(L"--profile");
            if (value == nullptr) {
                return false;
            }
            options.profilePath = value;
        } else if (arg == L"--driver") {
            const wchar_t* value = next(L"--driver");
            if (value == nullptr) {
                return false;
            }
            options.driverPath = value;
        } else if (arg == L"-h" || arg == L"--help" || arg == L"/?") {
            options.mode = Mode::None;
            error.clear();
            return true;
        } else {
            error = L"Unknown argument: " + arg;
            return false;
        }
    }

    if (modeCount > 1) {
        error = L"Pick one mode";
        return false;
    }
    if (options.mode == Mode::Install) {
        options.perma = true;
    }
    ApplyDefaults(options);
    return true;
}

void ApplyDefaults(Options& options)
{
    /*
     * Game-safe is the one mode a kernel anti-cheat can survive: the identity
     * is written through user-mode surfaces that persist on their own, and
     * nothing of ours is resident in the kernel for Hyperion, EAC or BattlEye
     * to enumerate. The disk, volume and SMBIOS spoofs are filter-backed and
     * therefore mutually exclusive with that.
     */
    /*
     * Every applying mode is user-mode first. A kernel anti-cheat refuses the
     * machine because of a resident filter, not because the identity changed,
     * so the default writes only surfaces that survive on their own: registry,
     * MAC, host name, EDID and the mssmbios registry table. --kernel puts the
     * disk and volume serials back in play and gives that refusal back.
     *
     * The boot task stays: for perma it already runs --reapply --no-driver
     * --no-network, which is what republishes the SMBIOS table after mssmbios
     * restores the firmware copy at boot. A scheduled task is not a kernel
     * module, so it costs nothing with an anti-cheat watching.
     */
    const bool applying = options.mode == Mode::Spoof ||
                          options.mode == Mode::Temp ||
                          options.mode == Mode::Install;
    if (applying && !options.kernel) {
        options.gameSafe = true;
        options.noDriver = true;
        options.byovd = false;
    }
    if (options.profilePath.empty()) {
        options.profilePath = util::JoinPath(util::ExeDirectory(), L"profile.ini");
    }
    if (options.driverPath.empty()) {
        options.driverPath = util::JoinPath(util::ExeDirectory(), L"storhlp.sys");
    }
}

bool ProfileExists(const Options& options)
{
    return util::FileExists(options.profilePath);
}

void CopyText(char* destination, size_t capacity, const std::string& source)
{
    if (capacity == 0) {
        return;
    }
    const size_t length = source.size() < capacity - 1 ? source.size() : capacity - 1;
    memcpy(destination, source.data(), length);
    destination[length] = '\0';
}

/*
 * Partition number (1-based, matching \Device\Harddisk<N>\Partition<M>) for
 * the partition that starts at Offset on Disk, or 0 when it cannot be read.
 */
ULONG FindPartitionNumber(ULONG Disk, LONGLONG Offset)
{
    wchar_t path[32];
    swprintf_s(path, L"\\\\.\\PhysicalDrive%lu", Disk);

    HANDLE disk = CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                              OPEN_EXISTING, 0, nullptr);
    if (disk == INVALID_HANDLE_VALUE) {
        return 0;
    }

    std::vector<BYTE> buffer(4096);
    DWORD returned = 0;
    ULONG number = 0;
    if (DeviceIoControl(disk, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, nullptr, 0, buffer.data(),
                        static_cast<DWORD>(buffer.size()), &returned, nullptr)) {
        const auto* layout = reinterpret_cast<PDRIVE_LAYOUT_INFORMATION_EX>(buffer.data());
        for (ULONG index = 0; index < layout->PartitionCount; ++index) {
            if (layout->PartitionEntry[index].StartingOffset.QuadPart == Offset) {
                number = index + 1;
                break;
            }
        }
    }
    CloseHandle(disk);
    return number;
}

/*
 * Resolve where each drive letter actually sits. The driver needs this to put
 * the spoofed serial into the boot-sector read that mountmgr and the file
 * system use to stamp the volume; without it the serial is cached before any
 * filter can reach it.
 */
void FillVolumeLocations(HWID_CONFIG& config)
{
    for (ULONG index = 0; index < HWID_MAX_VOLUMES; ++index) {
        config.VolumeDisk[index] = 0xFFFFFFFFUL;
        config.VolumePartition[index] = 0;
        config.VolumeOffset[index] = 0;
    }

    for (ULONG index = 0; index < HWID_MAX_VOLUMES; ++index) {
        wchar_t root[16];
        swprintf_s(root, L"\\\\.\\%c:", static_cast<wchar_t>(L'A' + index));

        /* The volume device, not the directory: "C:\" needs backup semantics. */
        HANDLE volume = CreateFileW(root, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                   OPEN_EXISTING, 0, nullptr);
        if (volume == INVALID_HANDLE_VALUE) {
            continue;
        }

        VOLUME_DISK_EXTENTS extents{};
        DWORD returned = 0;
        if (DeviceIoControl(volume, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, nullptr, 0, &extents,
                            sizeof(extents), &returned, nullptr) &&
            extents.NumberOfDiskExtents >= 1) {
            const LONGLONG offset = extents.Extents[0].StartingOffset.QuadPart;
            config.VolumeDisk[index] = extents.Extents[0].DiskNumber;
            config.VolumeOffset[index] = offset;
            config.VolumePartition[index] = FindPartitionNumber(extents.Extents[0].DiskNumber,
                                                                offset);
        }
        CloseHandle(volume);
    }
}

HWID_CONFIG BuildConfig(const Identity& identity, const Options& options)
{
    HWID_CONFIG config{};
    config.Size = sizeof(config);
    config.Version = HWID_CONFIG_VERSION;
    config.Generation = 1;

    if (!options.noDriver) {
        config.Flags |= HWID_CFG_DISK_SERIAL | HWID_CFG_VOLUME_SERIAL | HWID_CFG_SMBIOS;
    }
    if (options.noRegistry) {
        config.Flags &= ~HWID_CFG_SMBIOS;
    }
    /*
     * PERSIST is what makes the identity survive the boot. The boot task runs
     * --reapply, which is not "perma" by flag - and that run used to clear the
     * persisted configuration, so the very task meant to keep it alive wiped it
     * and the next boot started with nothing.
     */
    if (!options.noDriver &&
        (options.perma || (options.mode != Mode::Temp && smbios::BootTaskInstalled()))) {
        config.Flags |= HWID_CFG_PERSIST;
    }

    for (size_t index = 0; index < identity.diskSerials.size() && index < HWID_MAX_DISKS;
         index++) {
        CopyText(config.DiskSerial[index], sizeof(config.DiskSerial[index]),
                 identity.diskSerials[index]);
    }
    for (size_t index = 0; index < identity.diskModels.size() && index < HWID_MAX_DISKS;
         index++) {
        CopyText(config.DiskModel[index], sizeof(config.DiskModel[index]),
                 identity.diskModels[index]);
        CopyText(config.DiskFirmware[index], sizeof(config.DiskFirmware[index]),
                 identity.diskFirmwares[index]);
        CopyText(config.DiskVendor[index], sizeof(config.DiskVendor[index]),
                 identity.diskVendors[index]);
    }
    for (size_t index = 0; index < identity.volumeSerials.size() && index < HWID_MAX_VOLUMES;
         index++) {
        CopyText(config.VolumeSerial[index], sizeof(config.VolumeSerial[index]),
                 identity.volumeSerials[index]);
    }
    for (size_t index = 0; index < identity.memorySerials.size() && index < HWID_MAX_MEMORY;
         index++) {
        CopyText(config.MemorySerial[index], sizeof(config.MemorySerial[index]),
                 identity.memorySerials[index]);
    }

    CopyText(config.SystemUuid, sizeof(config.SystemUuid), identity.systemUuid);
    CopyText(config.SystemSerial, sizeof(config.SystemSerial), identity.systemSerial);
    CopyText(config.BaseboardSerial, sizeof(config.BaseboardSerial), identity.baseboardSerial);
    CopyText(config.ChassisSerial, sizeof(config.ChassisSerial), identity.chassisSerial);

    CopyText(config.BiosVendor, sizeof(config.BiosVendor), identity.biosVendor);
    CopyText(config.BiosVersion, sizeof(config.BiosVersion), identity.biosVersion);
    CopyText(config.BiosReleaseDate, sizeof(config.BiosReleaseDate), identity.biosReleaseDate);

    CopyText(config.SystemManufacturer, sizeof(config.SystemManufacturer),
             identity.systemManufacturer);
    CopyText(config.SystemProductName, sizeof(config.SystemProductName),
             identity.systemProductName);
    CopyText(config.SystemVersion, sizeof(config.SystemVersion), identity.systemVersion);
    CopyText(config.SystemFamily, sizeof(config.SystemFamily), identity.systemFamily);
    CopyText(config.SystemSku, sizeof(config.SystemSku), identity.systemSku);

    CopyText(config.BaseboardManufacturer, sizeof(config.BaseboardManufacturer),
             identity.baseboardManufacturer);
    CopyText(config.BaseboardProduct, sizeof(config.BaseboardProduct),
             identity.baseboardProduct);
    CopyText(config.BaseboardVersion, sizeof(config.BaseboardVersion),
             identity.baseboardVersion);

    CopyText(config.ChassisManufacturer, sizeof(config.ChassisManufacturer),
             identity.chassisManufacturer);
    CopyText(config.ChassisVersion, sizeof(config.ChassisVersion), identity.chassisVersion);

    FillVolumeLocations(config);
    return config;
}

/*
 * A profile carries an identity, not a machine. When one arrives from another
 * PC it brings none of its history: no originals snapshot (that is DPAPI-sealed
 * per user per machine) and the served table is still the firmware one. The
 * tool would apply someone else's serials and report success, so say it plainly
 * before any surface is touched. Detection only — the operator decides.
 */
void WarnIfProfileIsForeign(const Options& options, const Identity& identity)
{
    if (!util::FileExists(options.profilePath)) {
        return;
    }
    const smbios::State table = smbios::Inspect(&identity);
    if (!table.readable || table.servesProfile || table.originals) {
        return;
    }
    util::Log(util::Level::Warn,
              L"This profile has no history on this machine: no captured originals, firmware "
              L"table intact.");
    util::Log(util::Level::Warn,
              L"  if it came from another PC, this run writes that machine's identity here.");
    util::Log(util::Level::Info,
              L"  delete profile.ini to generate a local identity, or keep it deliberately.");
}

bool LoadOrCreateProfile(const Options& options, bool regenerate, Identity& identity,
                         std::wstring& error)
{
    if (!regenerate && util::FileExists(options.profilePath)) {
        if (LoadIdentity(options.profilePath, identity, error)) {
            util::Logf(util::Level::Ok, L"Profile loaded: %ls", options.profilePath.c_str());
            WarnIfProfileIsForeign(options, identity);
            return true;
        }
        util::Logf(util::Level::Warn, L"%ls", error.c_str());
        util::Log(util::Level::Info, L"Falling back to a freshly generated identity.");
    }

    identity = GenerateIdentity(options.seed);
    util::Logf(util::Level::Ok, L"New identity seed %016llx",
               static_cast<unsigned long long>(identity.seed));
    return true;
}

int DoUnload(const Options& options)
{
    util::Log(util::Level::Step, L"Stopping driver service");
    std::wstring error;
    if (!DriverClient::StopAndDelete(error)) {
        util::Logf(util::Level::Error, L"%ls", error.c_str());
        return 1;
    }
    util::Log(util::Level::Ok, L"Driver service removed");
    UNREFERENCED_PARAMETER(options);
    return 0;
}

int DoStatus(const Options& options)
{
    const KernelGate gate = InspectKernel(options.driverPath);

    util::Log(util::Level::Info, L"  -- platform --");
    util::Logf(util::Level::Info, L"  secure boot        %ls", OnOff(gate.secureBoot).c_str());
    util::Logf(util::Level::Info, L"  test signing       %ls", OnOff(gate.testSigning).c_str());
    util::Logf(util::Level::Info, L"  memory integrity   %ls", OnOff(gate.hvci).c_str());
    if (gate.signer.empty()) {
        util::Log(util::Level::Info, L"  driver signature   none");
    } else {
        util::Logf(util::Level::Info, L"  driver signature   %ls", gate.signer.c_str());
        if (!gate.authority.empty()) {
            util::Logf(util::Level::Info, L"  signed through     %ls", gate.authority.c_str());
        }
    }
    if (gate.canStart) {
        util::Log(util::Level::Info, L"  kernel surfaces    available");
    } else {
        util::Logf(util::Level::Warn, L"  kernel surfaces    blocked - %ls", gate.blocker.c_str());
    }

    /*
     * The free path: a signed vulnerable driver clears the signature check for
     * one boot. Loaded before the badge below, because a driver that is
     * already running on this path is proof the check is clear - and the badge
     * has to report that instead of predicting a refusal that did not happen.
     */
    const byovd::Config byovdState = byovd::Load(util::ExeDirectory());

    /*
     * The one line that answers "can I test a ban from here". A protected title
     * needs test signing off and a driver the kernel accepted. Two ways there:
     * an image Microsoft signed, or a cleared signature check for this boot,
     * which is what a live driver under BYOVD means. test signing off plus a
     * running service is the state where the identity a game sees is the
     * profile.
     */
    const bool attested = gate.signer.find(L"Microsoft") != std::wstring::npos ||
                          gate.authority.find(L"Microsoft") != std::wstring::npos;
    if (!gate.serviceRunning && !gate.testSigning) {
        /*
         * The default state. No service of ours is loaded and the boot policy
         * is untouched, which is the only configuration a kernel anti-cheat
         * has no complaint about. The disk and volume serials are real here;
         * everything the user-mode pass writes is still spoofed.
         */
        util::Log(util::Level::Ok,
                  L"  game ready         yes - user-mode identity, nothing resident in the kernel");
    } else if (gate.testSigning) {
        util::Log(util::Level::Warn,
                  L"  game ready         no - test signing is on, kernel anti-cheat will not run");
    } else if (gate.serviceRunning && (attested || byovdState.found)) {
        util::Log(util::Level::Ok,
                  L"  game ready         yes - driver live, test signing off");
        if (!attested) {
            util::Log(util::Level::Info,
                      L"                     signature check cleared for this boot by byovd");
            util::Log(util::Level::Info,
                      L"                     a kernel anti-cheat can see the loader and the patch");
        }
    } else if (!attested) {
        util::Logf(util::Level::Warn,
                   L"  game ready         no - image is %ls, Windows will not load it here",
                   gate.signer.empty() ? L"unsigned" : gate.signer.c_str());
        if (byovdState.found) {
            util::Log(util::Level::Info,
                      L"                     byovd is configured: --reapply --byovd clears the check"
                      L" for this boot");
        } else {
            util::Log(util::Level::Info,
                      L"                     attestation signing is the route: build.ps1 -Package");
        }
    } else if (!gate.canStart) {
        util::Logf(util::Level::Warn, L"  game ready         no - %ls", gate.blocker.c_str());
    } else {
        util::Log(util::Level::Ok,
                  L"  game ready         yes - attested image, test signing off");
    }

    if (byovdState.found) {
        util::Logf(util::Level::Info, L"  byovd              ready: %ls, provider %ls",
                   byovdState.kdu.c_str(), byovdState.provider.c_str());
    } else {
        util::Logf(util::Level::Info, L"  byovd              not set up - %ls",
                   byovdState.missing.c_str());
    }

    /*
     * The firmware table is read and written from ring 3, so it is reported
     * here whether or not the driver is loaded. It is the one kernel-class
     * surface that works under Secure Boot with only a local signature.
     */
    Identity identity;
    std::wstring tableError;
    const bool haveProfile = util::FileExists(options.profilePath) &&
                             LoadIdentity(options.profilePath, identity, tableError);
    const smbios::State table = smbios::Inspect(haveProfile ? &identity : nullptr);
    util::Log(util::Level::Info, L"  -- smbios (user mode) --");
    if (!table.readable) {
        util::Log(util::Level::Warn, L"  table              not readable on this account");
    } else {
        util::Logf(util::Level::Info, L"  table              %zu bytes", table.bytes);
        util::Logf(util::Level::Info, L"  originals          %ls",
                   table.originals ? L"captured" : L"none");
        util::Logf(util::Level::Info, L"  served             %ls",
                   table.spoofed ? L"rewritten table" : L"firmware table");
        if (table.profileFields > 0) {
            util::Logf(util::Level::Info, L"  profile fields     %zu of %zu",
                       table.matchedFields, table.profileFields);
        }
    }
    /* An unelevated query cannot see a SYSTEM task, and "absent" would be a
       lie in the other direction. Say which it is. */
    const std::wstring untasked = util::IsElevated() ? L"absent" : L"not checked (needs admin)";
    util::Logf(util::Level::Info, L"  boot task          %ls",
               smbios::BootTaskInstalled() ? L"installed (SYSTEM, ONSTART)" : untasked.c_str());
    util::Logf(util::Level::Info, L"  drop-back task     %ls",
               smbios::RestoreTaskInstalled() ? L"armed (temp mode, next boot)"
                                              : untasked.c_str());

    DriverClient client;
    std::wstring error;
    if (!client.Open(error)) {
        util::Logf(util::Level::Warn, L"%ls", error.c_str());
        util::Log(util::Level::Info,
                  L"Driver not loaded. Registry, hostname and network surfaces are unaffected.");
        return 0;
    }

    HWID_STATUS status{};
    if (!client.GetStatus(status, error)) {
        util::Logf(util::Level::Error, L"%ls", error.c_str());
        return 1;
    }

    util::Log(util::Level::Info, L"  -- driver --");
    util::Logf(util::Level::Info, L"  version            %lu.%lu", status.DriverVersion >> 16,
               status.DriverVersion & 0xFFFF);
    util::Logf(util::Level::Info, L"  config generation  %lu", status.ConfigGeneration);
    util::Logf(util::Level::Info, L"  flags              0x%08lX", status.Flags);
    util::Logf(util::Level::Info, L"  disk filters       %lu", status.DiskFilters);
    util::Logf(util::Level::Info, L"  partition filters  %lu", status.PartitionFilters);
    util::Logf(util::Level::Info, L"  volume filters     %lu", status.VolumeFilters);
    util::Logf(util::Level::Info, L"  smbios active      %lu", status.SmbiosActive);
    util::Logf(util::Level::Info, L"  smbios bytes       %lu", status.SmbiosBytes);
    /*
     * Fields counts the rewrites the driver did itself. The normal path hands
     * it a finished table built in user mode, so zero here does not mean the
     * table is untouched - the byte count above is the real evidence.
     */
    if (status.SmbiosFieldsPatched > 0) {
        util::Logf(util::Level::Info, L"  smbios fields      %lu rewritten in kernel",
                   status.SmbiosFieldsPatched);
    } else {
        util::Log(util::Level::Info,
                  L"  smbios fields      0 - the whole table was published from user mode");
    }
    util::Logf(util::Level::Info, L"  persisted config   %lu", status.Persisted);
    util::Logf(util::Level::Info,
               L"  volume skip        status %lu, small buffer %lu, irql %lu",
               status.VolumeSkipStatus, status.VolumeSkipSize, status.VolumeSkipIrql);
    util::Logf(util::Level::Info, L"  volume queries     %lu seen, %lu patched, %lu deferred, %lu skipped",
               status.VolumeQueries, status.VolumePatched, status.VolumeDeferred,
               status.VolumeSkipped);
    util::Logf(util::Level::Info, L"  disk queries       %lu seen, %lu patched", status.DiskQueries,
               status.DiskPatched);
    util::Logf(util::Level::Info, L"  volume VPB         %lu of %lu usable", status.VolumeVpb,
               status.VolumeFilters);
    util::Logf(util::Level::Info, L"  smbios reapplies   %lu (boot self-repair)", status.SmbiosReapplies);
    util::Logf(util::Level::Info, L"  self-repair passes %lu", status.BootRuns);
    util::Logf(util::Level::Info, L"  boot sectors       %lu patched", status.BootSectorsPatched);
    util::Logf(util::Level::Info,
               L"  mssmbios filter    %hs, %lu request(s), %lu answered with the table",
               status.SmbiosAttached ? "attached" : "not attached", status.SmbiosQueries,
               status.SmbiosPatched);
    util::Logf(util::Level::Info,
               L"  physical smbios    0x%08lX, %lu patch(es), anchor 0x%04lX, table 0x%llX "
               L"(%lu bytes, first 0x%08lX)",
               static_cast<unsigned long>(status.PhysSmbiosStatus), status.PhysSmbiosPatched,
               status.PhysAnchorOffset, status.PhysTableAddress, status.PhysTableLength,
               status.PhysFirstBytes);
    util::Logf(util::Level::Info, L"  firmware originals %lu bytes, build status 0x%08lX",
               status.SmbiosOriginBytes, static_cast<unsigned long>(status.SmbiosBuildStatus));
    util::Logf(util::Level::Info, L"  disk attach        0:0x%08lX 1:0x%08lX 2:0x%08lX 3:0x%08lX",
               status.DiskAttachStatus[0], status.DiskAttachStatus[1], status.DiskAttachStatus[2],
               status.DiskAttachStatus[3]);
    util::Logf(util::Level::Info, L"  minifilter         status 0x%08lX, %lu volume(s) mapped",
               static_cast<unsigned long>(status.FltStatus), status.FltVolumes);
    util::Logf(util::Level::Info, L"  volume attach      C:0x%08lX D:0x%08lX E:0x%08lX F:0x%08lX",
               status.VolumeAttachStatus[0], status.VolumeAttachStatus[1],
               status.VolumeAttachStatus[2], status.VolumeAttachStatus[3]);
    util::Logf(util::Level::Info, L"  smbios write       open 0x%08lX set 0x%08lX",
               static_cast<unsigned long>(status.SmbiosOpenStatus),
               static_cast<unsigned long>(status.SmbiosWriteStatus));
    return 0;
}

int DoRestore(const Options& options)
{
    std::vector<std::wstring> failures;

    if (options.tempRestore) {
        util::Log(util::Level::Info, L"Running the scheduled drop-back for a temporary identity");
    }

    util::Log(util::Level::Step, L"Clearing driver configuration");
    DriverClient client;
    std::wstring error;
    if (client.Open(error)) {
        if (options.dryRun) {
            util::Log(util::Level::Info, L"  dry-run: would clear driver config");
        } else if (!client.Clear(error)) {
            util::Logf(util::Level::Warn, L"%ls", error.c_str());
            failures.push_back(L"driver clear");
        } else {
            util::Log(util::Level::Ok, L"  driver config cleared");
        }
        client.Close();
    } else {
        util::Logf(util::Level::Info, L"  driver not open, nothing to clear (%ls)",
                   error.c_str());
    }

    if (!options.noRegistry) {
        util::Log(util::Level::Step, L"Restoring the SMBIOS table");
        size_t tableBytes = 0;
        if (!smbios::Restore(options.dryRun, tableBytes, error)) {
            util::Logf(util::Level::Error, L"  %ls", error.c_str());
            failures.push_back(L"smbios restore");
        }
    }

    if (!options.noRegistry) {
        util::Log(util::Level::Step, L"Restoring registry values");
        RegistrySpoofer spoofer;
        if (!spoofer.Restore(options.dryRun, error)) {
            util::Logf(util::Level::Error, L"%ls", error.c_str());
            failures.push_back(L"registry restore");
        }
    }

    if (!options.noNetwork) {
        util::Log(util::Level::Step, L"Clearing MAC overrides");
        Identity identity;
        std::vector<std::wstring> guids;
        for (const NetAdapter& adapter : NetworkSpoofer::Enumerate()) {
            guids.push_back(adapter.guid);
        }
        if (!NetworkSpoofer::Restore(identity, options.dryRun, error)) {
            util::Logf(util::Level::Warn, L"%ls", error.c_str());
            failures.push_back(L"network restore");
        }
        if (!options.noRestart && !options.dryRun && !guids.empty()) {
            (void)NetworkSpoofer::RestartAdapters(guids, error);
        }
    }

    /*
     * A restore cancels any pending temporary drop-back: leaving the task
     * behind would fire a second restore on a machine that is already clean.
     */
    if (!options.dryRun) {
        util::Log(util::Level::Step, L"Clearing the temporary drop-back task");
        if (!smbios::RemoveRestoreTask(error)) {
            util::Logf(util::Level::Warn, L"  %ls", error.c_str());
            failures.push_back(L"temp restore task");
        } else {
            util::Log(util::Level::Ok, L"  no pending drop-back");
        }
    }

    util::Log(util::Level::Info, L"Reboot to fully retire hostname and volume changes.");
    g_lastIssues = failures;
    return failures.empty() ? 0 : 1;
}

/*
 * Perma teardown. The driver holds the stored config and the rewritten
 * firmware table, so it is cleared first, then the service is removed,
 * then the registry and NIC values go back. Doing it in the other order
 * would let a still-running driver re-apply the identity on the way out.
 */
int DoUninstall(const Options& options)
{
    util::Log(util::Level::Step, L"Restoring machine identity");
    const int restoreCode = DoRestore(options);
    if (restoreCode != 0) {
        return restoreCode;
    }
    if (options.dryRun) {
        util::Log(util::Level::Info, L"  dry-run: would delete the driver service");
        return 0;
    }

    util::Log(util::Level::Step, L"Removing driver service");
    std::wstring error;
    if (!DriverClient::StopAndDelete(error)) {
        util::Logf(util::Level::Error, L"  %ls", error.c_str());
        g_lastIssues.push_back(L"driver service");
        return 1;
    }
    util::Log(util::Level::Ok, L"  service deleted");

    if (!options.noTask) {
        util::Log(util::Level::Step, L"Removing the boot task");
        if (!smbios::RemoveBootTask(error)) {
            util::Logf(util::Level::Error, L"  %ls", error.c_str());
            g_lastIssues.push_back(L"boot task");
            return 1;
        }
        util::Log(util::Level::Ok, L"  boot task removed");
    }

    util::Log(util::Level::Ok, L"Uninstalled. Reboot to retire the remaining cached values.");
    return 0;
}

int DoVerify(const Options& options)
{
    Identity identity;
    std::wstring error;
    if (!LoadIdentity(options.profilePath, identity, error)) {
        util::Logf(util::Level::Error, L"%ls", error.c_str());
        util::Log(util::Level::Info, L"Nothing to verify. Run --spoof first.");
        g_lastIssues.push_back(L"no profile to verify");
        return 1;
    }

    Verifier::PrintIdentity(identity);
    WarnIfProfileIsForeign(options, identity);
    if (util::Reveal()) {
        util::Log(util::Level::Warn,
                  L"  reveal is on: real values print in clear, this log holds them");
    } else {
        util::Log(util::Level::Info,
                  L"  real values are masked below; only profile values print in clear");
    }

    /*
     * Name the kernel state up front. Otherwise every firmware surface shows
     * up as a mismatch with no visible reason, which reads like a bug.
     */
    const KernelGate gate = InspectKernel(options.driverPath);
    if (!gate.serviceRunning) {
        util::Logf(util::Level::Info, L"  kernel surfaces: %ls",
                   gate.canStart ? L"driver not loaded in this boot" : gate.blocker.c_str());
    }

    std::wstring smbiosDetail;
    if (Verifier::SmbiosServed(smbiosDetail)) {
        util::Logf(util::Level::Info, L"  %ls", smbiosDetail.c_str());
    } else {
        util::Logf(util::Level::Warn, L"  smbios: %ls", smbiosDetail.c_str());
    }

    util::Log(util::Level::Step, L"Comparing live values");
    std::vector<std::wstring> problems;
    size_t masked = 0;
    const bool match = Verifier::Compare(identity, problems, &masked);
    for (const std::wstring& problem : problems) {
        util::Logf(util::Level::Error, L"  %ls", problem.c_str());
    }
    if (match) {
        util::Log(util::Level::Ok, L"Every readable surface reads back as the profile.");
        return 0;
    }
    if (masked > 0) {
        if (util::Reveal()) {
            util::Logf(util::Level::Warn,
                       L"%zu real value(s) above are printed in clear because reveal is on.",
                       masked);
        } else {
            util::Logf(util::Level::Warn,
                       L"%zu real value(s) were masked above; this log holds no clear text.",
                       masked);
        }
        std::wstring detail =
            std::to_wstring(masked) + L" surface(s) still read real (masked";
        if (!gate.serviceRunning && !gate.tag.empty()) {
            detail += L", " + gate.tag;
        }
        detail += L")";
        g_lastIssues.push_back(detail);
    } else {
        g_lastIssues.push_back(L"verify found mismatches");
    }
    util::Logf(util::Level::Warn, L"%zu mismatches. Re-run --reapply (and reboot if needed).",
               problems.size());
    return 1;
}

int DoSpoof(const Options& options)
{
    const bool regenerate =
        (options.mode == Mode::Spoof || options.mode == Mode::Install) && !options.keepProfile;

    Identity identity;
    std::wstring error;
    if (!LoadOrCreateProfile(options, regenerate, identity, error)) {
        return 1;
    }

    if (options.dryRun) {
        util::Log(util::Level::Step, L"Dry run: no changes will be written");
    }

    /* Named failures, not just a count: "1 problem" is useless without it. */
    std::vector<std::wstring> failures;
    DriverClient client;
    bool driverReady = false;
    bool taskArmed = false;
    bool driverStaged = false;
    const HWID_CONFIG config = BuildConfig(identity, options);

    /*
     * The free driver-load path arms itself. A bundled byovd folder next to a
     * gate that refuses the image is exactly the case it exists for, so a user
     * clicking PERMANENT never has to know the flag exists. An explicit --byovd
     * still forces it on a gate that looks fine, which is what the one-shot
     * smoke test wants.
     */
    bool armByovd = options.byovd;

    if (!options.noDriver) {
        const KernelGate gate = InspectKernel(options.driverPath);
        if (!gate.canStart && !armByovd && !options.dryRun) {
            const byovd::Config probe = byovd::Load(util::ExeDirectory());
            if (probe.found) {
                armByovd = true;
                util::Log(util::Level::Info,
                          L"  byovd is bundled here; it will clear the signature check");
            }
        }

        /*
         * An AUTO_START service is loaded by the kernel before any task can
         * run, so on the BYOVD path it would be refused at that point and
         * marked failed. The boot task starts it instead, after it has cleared
         * the signature check, which is why this stays DEMAND_START there.
         */
        const DWORD startType = (options.perma && !armByovd) ? SERVICE_AUTO_START
                                                             : SERVICE_DEMAND_START;
        util::Log(util::Level::Step, startType == SERVICE_AUTO_START
                                         ? L"Driver (AUTO_START, perma)"
                                         : L"Driver (demand start)");
        util::Logf(util::Level::Info, L"  platform: Secure Boot %ls, test signing %ls, image %ls",
                   OnOff(gate.secureBoot).c_str(), OnOff(gate.testSigning).c_str(),
                   gate.signer.empty() ? L"unsigned" : gate.signer.c_str());
        if (!gate.canStart) {
            util::Logf(util::Level::Warn, L"  expected: %ls", gate.blocker.c_str());
            util::Log(util::Level::Info,
                      L"  boot configuration is left alone; a refused load is rolled back");
        }

        if (armByovd && !gate.canStart && !options.dryRun) {
            util::Log(util::Level::Step, L"  Driver signature enforcement");
            const byovd::Config byovdConfig = byovd::Load(util::ExeDirectory());
            std::wstring byovdError;
            if (!byovd::Disable(byovdConfig, byovdError)) {
                util::Logf(util::Level::Warn, L"  %ls", byovdError.c_str());
                util::Log(util::Level::Info,
                          L"  carrying on; the kernel will refuse this image as it did before");
            } else {
                util::Log(util::Level::Ok, L"  g_CiOptions cleared for this boot only");
            }
        }

        if (options.dryRun) {
            util::Logf(util::Level::Info, L"  dry-run: would install %ls and attach filters",
                       options.driverPath.c_str());
            driverReady = true;
        } else if (options.stage && options.perma) {
            /*
             * The image is written now and loaded by the kernel at the next
             * boot. Used when test signing is enabled in the boot store but
             * is not in effect yet: starting here would only fail, and the
             * rollback would throw away the work the reboot was for.
             */
            if (!DriverClient::StageForNextBoot(options.driverPath, config, error)) {
                util::Logf(util::Level::Error, L"  %ls", error.c_str());
                failures.push_back(L"driver staging");
            } else {
                driverStaged = true;
                util::Log(util::Level::Ok,
                          L"  staged: AUTO_START service, image copied, config stored");
                util::Log(util::Level::Info,
                          L"  the kernel loads it at the next boot; nothing starts now");
            }
        } else if (!DriverClient::InstallAndStart(options.driverPath, startType, error)) {
            util::Logf(util::Level::Error, L"  %ls", error.c_str());
            util::Log(util::Level::Warn, L"  Continuing with registry and network only.");
            failures.push_back(gate.tag.empty() ? std::wstring(L"kernel surfaces")
                                                : L"kernel surfaces (" + gate.tag + L")");
        } else {
            util::Log(util::Level::Ok, L"  service running");
            driverReady = client.Open(error);
            if (!driverReady) {
                util::Logf(util::Level::Error, L"  %ls", error.c_str());
                failures.push_back(L"kernel device");
            }
        }
    } else {
        util::Log(util::Level::Info, L"Driver disabled by --no-driver");
    }

    if (!options.noNetwork) {
        util::Log(util::Level::Step, L"Network adapters");
        size_t written = 0;
        if (!NetworkSpoofer::Apply(identity, options.dryRun, written, error)) {
            util::Logf(util::Level::Warn, L"  %ls", error.c_str());
        }

        if (!options.noRestart && !options.dryRun && written > 0) {
            std::vector<std::wstring> guids;
            for (const MacAssignment& adapter : identity.adapters) {
                guids.push_back(adapter.adapterGuid);
            }
            if (!NetworkSpoofer::RestartAdapters(guids, error)) {
                util::Logf(util::Level::Warn, L"  %ls", error.c_str());
            }
        }
    }

    if (!options.noRegistry) {
        util::Log(util::Level::Step, L"Registry identity");
        RegistrySpoofer spoofer;
        if (!spoofer.Apply(identity, options.dryRun, error)) {
            util::Logf(util::Level::Error, L"  %ls", error.c_str());
            failures.push_back(L"registry");
        }
    }

    /*
     * The firmware table is a registry value, so this half of the SMBIOS
     * surface lands without the driver. WMI and GetSystemFirmwareTable('RSMB')
     * both read what is written here.
     */
    if (!options.noRegistry) {
        util::Log(util::Level::Step, L"SMBIOS table (user mode)");
        smbios::Result table;
        if (!smbios::Apply(identity, options.dryRun, table, error)) {
            util::Logf(util::Level::Error, L"  %ls", error.c_str());
            failures.push_back(L"smbios table");
        }
    }

    if (driverReady) {
        util::Log(util::Level::Step, L"Driver configuration");
        /*
         * Hand over the firmware originals first: the driver cannot rebuild the
         * table without them, and on an early-load boot the mssmbios read is
         * not guaranteed to have happened yet.
         */
        std::vector<uint8_t> firmwareOriginals;
        std::wstring originalsError;
        if (options.dryRun) {
            util::Log(util::Level::Info, L"  dry-run: would send firmware originals");
        } else if (!smbios::ReadOriginals(firmwareOriginals, originalsError)) {
            util::Logf(util::Level::Info, L"  firmware originals: %ls", originalsError.c_str());
        } else if (!client.SetSmbiosOrigin(firmwareOriginals, error)) {
            util::Logf(util::Level::Warn, L"  %ls", error.c_str());
        } else {
            util::Logf(util::Level::Info, L"  firmware originals sent (%zu bytes)",
                       firmwareOriginals.size());
        }

        /* The finished table, so the boot republishes identical bytes: the
           driver's own rebuild truncates strings it cannot grow in place. */
        std::vector<uint8_t> servedTable;
        std::wstring servedError;
        if (!options.dryRun && smbios::ReadServedTable(servedTable, servedError)) {
            if (!client.SetSmbiosTable(servedTable, error)) {
                util::Logf(util::Level::Warn, L"  %ls", error.c_str());
            } else {
                util::Logf(util::Level::Info, L"  finished table sent (%zu bytes)",
                           servedTable.size());
            }
        }
        if (options.dryRun) {
            util::Logf(util::Level::Info, L"  dry-run: would send %zu bytes, flags 0x%08lX",
                       sizeof(config), config.Flags);
        } else if (!client.SetConfig(config, error)) {
            util::Logf(util::Level::Error, L"  %ls", error.c_str());
            failures.push_back(L"driver config");
        } else {
            util::Log(util::Level::Ok, L"  configuration applied");

            /*
             * SET_CONFIG returning success only means the IOCTL landed. The
             * driver keeps the configuration it read at boot, and a build
             * whose HWID_CONFIG layout changed leaves an older image holding
             * an empty one - every surface then reads real while the install
             * says it worked. Read the generation back and say so.
             */
            HWID_STATUS applied{};
            if (client.GetStatus(applied, error) && applied.ConfigGeneration == 0) {
                util::Log(util::Level::Warn,
                          L"  the driver is running without a configuration (layout mismatch "
                          L"with the loaded image); reboot once and reapply");
            }
        }
        client.Close();
    }

    /*
     * Perma without a driver. mssmbios republishes the firmware table at every
     * boot, so the rewrite has to happen again after it does; a SYSTEM ONSTART
     * task is what makes the identity survive a reboot on a machine whose boot
     * policy refuses a locally signed kernel image.
     */
    if (options.perma && !options.noTask) {
        util::Log(util::Level::Step, L"Boot task (perma reapply)");
        if (options.dryRun) {
            util::Log(util::Level::Info,
                      L"  dry-run: would register a SYSTEM ONSTART task for --reapply");
        } else if (!smbios::InstallBootTask(
                       util::ExePath(),
                       armByovd ? L"--reapply --byovd --no-network --no-task"
                                : L"--reapply --no-driver --no-network --no-task",
                       error)) {
            util::Logf(util::Level::Error, L"  %ls", error.c_str());
            failures.push_back(L"boot task");
        } else {
            taskArmed = true;
            util::Log(util::Level::Ok,
                      L"  \"HWID Spoofer Reapply\" runs as SYSTEM at every start");
        }
    }

    /*
     * The two perma paths cancel each other. A pending temporary drop-back
     * would restore the machine over the identity a perma apply just armed,
     * and a reapply task would turn a temporary identity into a permanent
     * one, so whichever mode is being applied owns the machine.
     */
    if (!options.dryRun && !options.noTask) {
        if (options.mode == Mode::Temp) {
            std::wstring taskError;
            if (smbios::BootTaskInstalled() && !smbios::RemoveBootTask(taskError)) {
                util::Logf(util::Level::Warn, L"  %ls", taskError.c_str());
            }
        } else if (smbios::RestoreTaskInstalled()) {
            util::Log(util::Level::Step, L"Cancelling the pending temporary drop-back");
            std::wstring taskError;
            if (!smbios::RemoveRestoreTask(taskError)) {
                util::Logf(util::Level::Warn, L"  %ls", taskError.c_str());
                failures.push_back(L"temp restore task");
            } else {
                util::Log(util::Level::Ok, L"  drop-back task removed");
            }
        }
    }

    /*
     * Temp mode schedules its own undo. The task runs --restore once, at the
     * next boot, so the machine goes back to its own identifiers without the
     * user having to remember anything.
     */
    bool tempArmed = false;
    if (options.mode == Mode::Temp && !options.noTask) {
        util::Log(util::Level::Step, L"Drop-back task (one boot)");
        if (options.dryRun) {
            util::Log(util::Level::Info,
                      L"  dry-run: would register a SYSTEM ONSTART task for --restore");
        } else if (!smbios::InstallRestoreTask(util::ExePath(), error)) {
            util::Logf(util::Level::Error, L"  %ls", error.c_str());
            failures.push_back(L"temp restore task");
        } else {
            tempArmed = true;
            util::Log(util::Level::Ok,
                      L"  \"HWID Spoofer Temp Restore\" armed: the identity reverts at boot");
        }
    }

    if (!options.dryRun) {
        util::Log(util::Level::Step, L"Saving profile");
        if (!SaveIdentity(options.profilePath, identity, error)) {
            util::Logf(util::Level::Error, L"  %ls", error.c_str());
            failures.push_back(L"profile save");
        } else {
            util::Logf(util::Level::Ok, L"  %ls", options.profilePath.c_str());
        }
    }

    if (!options.dryRun) {
        util::Log(util::Level::Step, L"Verification");
        std::vector<std::wstring> problems;
        size_t masked = 0;
        if (Verifier::Compare(identity, problems, &masked)) {
            util::Log(util::Level::Ok, L"  every live surface reads back as the profile");
            util::Log(util::Level::Info,
                      L"  no real identifier is exposed: all values above are the spoof");
        } else {
            for (const std::wstring& problem : problems) {
                util::Logf(util::Level::Warn, L"  %ls", problem.c_str());
            }
            util::Log(util::Level::Info, L"  Mismatches usually need a reboot / driver reload.");
            if (masked > 0) {
                if (util::Reveal()) {
                    util::Logf(util::Level::Warn,
                               L"  %zu real value(s) printed in clear; reveal is on.", masked);
                } else {
                    util::Logf(util::Level::Info,
                               L"  %zu real value(s) masked; this log holds no clear text.",
                               masked);
                }
            }
            if (util::Reveal()) {
                util::Log(util::Level::Info,
                          L"  (profile) lines are the spoof; [real] lines are this machine's id.");
            } else {
                util::Log(util::Level::Info,
                          L"  (profile) lines are the spoof; [real, masked] lines are what still");
                util::Log(util::Level::Info, L"  reads the machine's true id, shape only.");
            }
        }
    }

    if (failures.empty()) {
        if (options.perma && driverReady) {
            util::Log(util::Level::Ok,
                      L"Perma armed. The driver starts with Windows and reloads this identity.");
            util::Log(util::Level::Info,
                      L"Reboot once, then --status should show persisted=1 with no user action.");
        } else if (options.perma && driverStaged) {
            util::Log(util::Level::Ok,
                      L"Perma staged. Reboot once: the driver loads before logon and applies");
            util::Log(util::Level::Info,
                      L"the stored config, then --status reports persisted=1 with no user action.");
        } else if (options.mode == Mode::Temp && tempArmed) {
            util::Log(util::Level::Ok,
                      L"Temporary identity live. Reboot once and the machine is back to its own.");
            util::Log(util::Level::Info,
                      L"Nothing survives the boot: no stored config, no auto-start service.");
        } else if (options.perma && taskArmed) {
            util::Log(util::Level::Ok,
                      L"Perma armed without the driver: the boot task reapplies this identity.");
            util::Log(util::Level::Info,
                      L"Reboot once, then --status should show the table rewritten, no user action.");
        } else {
            util::Log(util::Level::Ok,
                      L"Done. Reboot once so every consumer sees the new identity.");
        }
    } else {
        std::wstring names;
        for (const std::wstring& name : failures) {
            if (!names.empty()) {
                names += L", ";
            }
            names += name;
        }
        util::Logf(util::Level::Warn, L"Finished with %zu problem(s): %ls", failures.size(),
                   names.c_str());
        if (util::SecureBootEnabled()) {
            util::Log(util::Level::Info,
                      L"Secure Boot is untouched. Disk and volume serials need a Microsoft-signed "
                      L"image; registry, hostname, network and the SMBIOS table are applied and "
                      L"survive reboot.");
        }
    }
    g_lastIssues = failures;
    return failures.empty() ? 0 : 1;
}

const std::vector<std::wstring>& LastIssues()
{
    return g_lastIssues;
}

KernelGate InspectKernel(const std::wstring& driverPath)
{
    KernelGate gate;
    gate.secureBoot = util::SecureBootEnabled();
    gate.testSigning = util::TestSigningEnabled();
    gate.hvci = util::MemoryIntegrityEnabled();
    gate.serviceRunning = DriverClient::IsRunning();

    /*
     * Read the image before the running-service short-circuit. A live driver
     * returns early below, and the badge still has to name the signer of the
     * image that is loaded - leaving it blank made a working install report
     * "driver signature none" and then call itself unsigned.
     */
    util::DriverSignature signature{};
    if (util::FileExists(driverPath)) {
        signature = util::InspectSignature(driverPath);
        gate.signerValid = signature.valid;
        gate.signerMicrosoft = signature.microsoft;
        gate.signer = signature.subject;
        gate.authority = signature.authority;
    }

    if (gate.serviceRunning) {
        gate.canStart = true;
        gate.summary = L"KERNEL: ACTIVE";
        return gate;
    }

    if (!util::FileExists(driverPath)) {
        gate.summary = L"KERNEL: NO DRIVER";
        gate.blocker = L"no driver image next to the executable";
        gate.tag = L"no driver";
        return gate;
    }

    /*
     * This is a prediction for the status badge and the plan. The kernel's
     * own answer at StartService time wins; this only avoids surprising the
     * reader with a refusal it could have named in advance.
     */
    if (!signature.valid) {
        gate.summary = L"KERNEL: UNSIGNED";
        gate.blocker = L"the driver image carries no valid signature";
        gate.tag = L"unsigned driver";
    } else if (signature.microsoft) {
        gate.canStart = true;
        gate.summary = L"KERNEL: MICROSOFT SIGNED";
    } else if (gate.secureBoot) {
        gate.summary = L"KERNEL: SECURE BOOT";
        gate.blocker = L"Secure Boot is on and this image carries a local signature";
        gate.tag = L"secure boot";
    } else if (!gate.testSigning) {
        gate.summary = L"KERNEL: TEST MODE OFF";
        gate.blocker = L"test signing is off, so Windows refuses the local signature";
        gate.tag = L"test signing off";
    } else {
        gate.canStart = true;
        gate.summary = L"KERNEL: TEST MODE";
    }
    return gate;
}

int Run(const Options& options)
{
    g_lastIssues.clear();
    util::SetReveal(options.reveal);
    if (options.reveal) {
        util::Log(util::Level::Warn,
                  L"Reveal is on: real values print in clear. Do not share this log.");
    }
    switch (options.mode) {
    case Mode::Spoof:
    case Mode::Temp:
    case Mode::Reapply:
    case Mode::Install:
        return DoSpoof(options);
    case Mode::Restore:
        return DoRestore(options);
    case Mode::Uninstall:
        return DoUninstall(options);
    case Mode::Verify:
        return DoVerify(options);
    case Mode::Status:
        return DoStatus(options);
    case Mode::Unload:
        return DoUnload(options);
    case Mode::None:
        break;
    }
    PrintUsage();
    return 0;
}

} // namespace app

