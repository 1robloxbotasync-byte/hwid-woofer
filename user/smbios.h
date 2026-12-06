#pragma once

#include <windows.h>

#include <cstddef>
#include <string>
#include <vector>

#include "identity.h"

/*
 * SMBIOS table, user mode.
 *
 * mssmbios caches the raw firmware table at boot and publishes it as
 * HKLM\SYSTEM\CurrentControlSet\Services\mssmbios\Data\SMBiosData. Every
 * user-mode SMBIOS consumer (the WMI MSSmBios provider, Win32_BIOS,
 * Win32_BaseBoard, Win32_PhysicalMemory) reads that one value, and so does
 * GetSystemFirmwareTable('RSMB').
 *
 * The driver rewrites it from ring 0. This does the same rewrite from ring 3,
 * which is what lets the firmware surface work on a machine whose boot policy
 * refuses the driver. Original bytes are captured once, DPAPI-sealed, and put
 * back by Restore().
 */
namespace smbios {

struct Result {
    size_t fields = 0;         // profile fields the table carries afterwards
    size_t changed = 0;        // fields this run rewrote
    size_t bytes = 0;          // bytes served after the rewrite
    bool alreadyProfile = false;
    bool capturedOriginals = false;
};

// Rewrites SMBiosData from the identity. Fails without writing when the value
// is missing, not binary, or does not parse as a structure table.
bool Apply(const Identity& identity, bool dryRun, Result& result, std::wstring& error);

// Writes the captured firmware table back. A table that was already spoofed
// when this tool first ran is never captured, so Restore() reports instead of
// writing a spoof back over the machine's real one.
bool Restore(bool dryRun, size_t& bytes, std::wstring& error);

struct State {
    bool readable = false;
    bool originals = false;    // an originals file exists
    bool spoofed = false;      // served table differs from the captured originals
    bool servesProfile = false;
    size_t bytes = 0;
    size_t matchedFields = 0;
    size_t profileFields = 0;
};

// identity may be null when the caller has no profile to compare against.
State Inspect(const Identity* identity);

std::wstring OriginalsPath();

// Raw firmware table captured on this machine. Fails when none was captured,
// which is the normal state on a machine this tool has never touched.
bool ReadOriginals(std::vector<uint8_t>& table, std::wstring& error);

// The table currently served from the registry, after Apply. Handed to the
// driver so it republishes exactly the same bytes at boot.
bool ReadServedTable(std::vector<uint8_t>& table, std::wstring& error);

/*
 * Boot reapply without a driver: a SYSTEM ONSTART scheduled task that runs
 * "hwidspoof --reapply --no-driver --no-network". Perma mode uses it so the
 * identity survives reboot on machines where the kernel image cannot load.
 */
bool InstallBootTask(const std::wstring& executable, const std::wstring& arguments,
                      std::wstring& error);
bool RemoveBootTask(std::wstring& error);
bool BootTaskInstalled();

/*
 * Temporary identity drop-back. Temp mode applies the spoof now and registers
 * this SYSTEM ONSTART task, which runs "hwidspoof --restore --temp-restore"
 * after the next boot and then deletes itself. One boot cycle, no residue.
 */
bool InstallRestoreTask(const std::wstring& executable, std::wstring& error);
bool RemoveRestoreTask(std::wstring& error);
bool RestoreTaskInstalled();

} // namespace smbios
