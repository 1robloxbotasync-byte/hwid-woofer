#include "registry.h"

#include "util.h"

#include <dpapi.h>
#include <algorithm>
#include <cstdio>
#include <cwctype>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>

namespace {

constexpr wchar_t kCryptography[] = L"SOFTWARE\\Microsoft\\Cryptography";
constexpr wchar_t kCurrentVersion[] = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
constexpr wchar_t kSqmClient[] = L"SOFTWARE\\Microsoft\\SQMClient";
constexpr wchar_t kHwProfiles[] =
    L"SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001";
constexpr wchar_t kWindowsUpdate[] =
    L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate";
constexpr wchar_t kSystemInformation[] =
    L"SYSTEM\\CurrentControlSet\\Control\\SystemInformation";
constexpr wchar_t kComputerName[] =
    L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName";
constexpr wchar_t kActiveComputerName[] =
    L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName";

constexpr DWORD kAccess = KEY_READ | KEY_WRITE | KEY_WOW64_64KEY;

bool OpenForWrite(const std::wstring& subkey, HANDLE& key, std::wstring& error)
{
    HKEY handle = nullptr;
    const LSTATUS status = RegCreateKeyExW(HKEY_LOCAL_MACHINE, subkey.c_str(), 0, nullptr,
                                           REG_OPTION_NON_VOLATILE, kAccess, nullptr,
                                           &handle, nullptr);
    if (status != ERROR_SUCCESS) {
        error = L"RegCreateKeyEx(" + subkey + L") failed: " + util::FormatWin32Error(status);
        return false;
    }
    key = handle;
    return true;
}

std::wstring EscapeColumns(const std::wstring& text)
{
    std::wstring out = text;
    for (wchar_t& ch : out) {
        if (ch == L'\t' || ch == L'\r' || ch == L'\n') {
            ch = L' ';
        }
    }
    return out;
}

/*
 * Monitor EDID. `Enum\DISPLAY\*\*\Device Parameters\EDID` is where every
 * component that wants a monitor identity reads it, and the 32-bit serial at
 * offset 0x0C is what gets hashed. Each 128-byte block ends in a checksum
 * that must be recomputed or the blob is rejected as corrupt.
 */
static uint32_t DeriveEdidSerial(uint64_t seed, const std::wstring& monitorId, size_t index)
{
    uint64_t state = seed ^ 0x9E3779B97F4A7C15ull;
    for (const wchar_t ch : monitorId) {
        state ^= static_cast<uint64_t>(ch);
        state *= 0x100000001B3ull;
    }
    state ^= static_cast<uint64_t>(index) * 0xBF58476D1CE4E5B9ull;
    state ^= state >> 30;
    state *= 0xBF58476D1CE4E5B9ull;
    state ^= state >> 27;
    state *= 0x94D049BB133111EBull;
    state ^= state >> 31;
    return static_cast<uint32_t>(state);
}

static void ResealEdid(std::vector<uint8_t>& edid)
{
    for (size_t block = 0; block + 128 <= edid.size(); block += 128) {
        uint32_t sum = 0;
        for (size_t index = 0; index < 127; index++) {
            sum += edid[block + index];
        }
        edid[block + 127] = static_cast<uint8_t>((256 - (sum & 0xFF)) & 0xFF);
    }
}

static bool EnumChildKeys(const std::wstring& path, std::vector<std::wstring>& names,
                          std::wstring& error)
{
    names.clear();
    HKEY key = nullptr;
    const LSTATUS opened = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0,
                                         KEY_READ | KEY_WOW64_64KEY, &key);
    if (opened != ERROR_SUCCESS) {
        error.clear();
        return true;
    }

    for (DWORD index = 0;; index++) {
        wchar_t name[512]{};
        DWORD length = static_cast<DWORD>(std::size(name));
        const LSTATUS status = RegEnumKeyExW(key, index, name, &length, nullptr, nullptr,
                                             nullptr, nullptr);
        if (status == ERROR_NO_MORE_ITEMS) {
            break;
        }
        if (status != ERROR_SUCCESS) {
            error = L"RegEnumKeyEx(" + path + L") failed: " + util::FormatWin32Error(status);
            RegCloseKey(key);
            return false;
        }
        names.emplace_back(name, length);
    }
    RegCloseKey(key);
    error.clear();
    return true;
}

/*
 * The backup holds the machine's original hardware identity in clear text if
 * it is written as a plain ini. It is encrypted with DPAPI instead: the same
 * user on the same machine can read it for --restore, and nobody else can
 * lift the real serials out of the file.
 */
constexpr char kBackupMagic[8] = {'H', 'W', 'I', 'D', 'B', 'A', 'K', '1'};
/* Machine-scoped DPAPI. A temporary identity is reverted by a boot task that
   runs as SYSTEM, and SYSTEM cannot open a blob sealed for the user who
   installed it, so those values silently stayed spoofed. */
constexpr char kBackupMagicMachine[8] = {'H', 'W', 'I', 'D', 'B', 'A', 'K', '2'};

std::wstring MachineBackupPath()
{
    return L"C:\\ProgramData\\HwidSpoof\\backup.ini";
}

/* The machine-wide copy is the one the boot task can open. */
bool EnsureMachineBackupFolder()
{
    const wchar_t* folder = L"C:\\ProgramData\\HwidSpoof";
    if (CreateDirectoryW(folder, nullptr)) {
        return true;
    }
    const DWORD status = GetLastError();
    return status == ERROR_ALREADY_EXISTS;
}

std::vector<uint8_t> ProtectBackup(const std::string& plain, DWORD scope)
{
    DATA_BLOB input{};
    input.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(plain.data()));
    input.cbData = static_cast<DWORD>(plain.size());
    DATA_BLOB output{};
    if (!CryptProtectData(&input, L"hwidspoof registry backup", nullptr, nullptr, nullptr,
                          CRYPTPROTECT_UI_FORBIDDEN | scope, &output)) {
        return {};
    }
    std::vector<uint8_t> blob(output.pbData, output.pbData + output.cbData);
    LocalFree(output.pbData);
    return blob;
}

bool UnprotectBackup(const std::vector<uint8_t>& blob, DWORD scope, std::string& plain)
{
    if (blob.empty()) {
        return false;
    }
    DATA_BLOB input{};
    input.pbData = const_cast<BYTE*>(blob.data());
    input.cbData = static_cast<DWORD>(blob.size());
    DATA_BLOB output{};
    if (!CryptUnprotectData(&input, nullptr, nullptr, nullptr, nullptr,
                            CRYPTPROTECT_UI_FORBIDDEN | scope, &output)) {
        return false;
    }
    plain.assign(reinterpret_cast<const char*>(output.pbData), output.cbData);
    LocalFree(output.pbData);
    return true;
}

/*
 * Decodes any backup generation: plain text, user-scoped DPAPI from an earlier
 * install, or the machine-scoped form. The scope comes from the magic, and a
 * fallback try covers a blob handed to the other scope by mistake.
 */
bool DecodeBackup(const std::vector<uint8_t>& file, std::string& plain)
{
    const size_t header = sizeof(kBackupMagic) + sizeof(uint32_t);
    const bool machine =
        file.size() >= header && memcmp(file.data(), kBackupMagicMachine, sizeof(kBackupMagic)) == 0;
    const bool user =
        file.size() >= header && memcmp(file.data(), kBackupMagic, sizeof(kBackupMagic)) == 0;

    if (!machine && !user) {
        if (file.empty()) {
            return false;
        }
        /* Pre-encryption backups were plain text; still restorable. */
        plain.assign(reinterpret_cast<const char*>(file.data()), file.size());
        return true;
    }

    const std::vector<uint8_t> blob(file.begin() + header, file.end());
    if (machine && UnprotectBackup(blob, CRYPTPROTECT_LOCAL_MACHINE, plain)) {
        return true;
    }
    if (UnprotectBackup(blob, 0, plain)) {
        return true;
    }
    return UnprotectBackup(blob, CRYPTPROTECT_LOCAL_MACHINE, plain);
}

/*
 * Writes a backup the SYSTEM boot task can read. The machine-wide path is used
 * whenever it can be created; only a non-elevated run falls back to the
 * executable folder, and then the blob is user-scoped because it has to be.
 */
bool WriteEncryptedBackup(const std::wstring& preferredPath, const std::string& plain,
                          std::wstring& error)
{
    std::wstring path = preferredPath;
    bool machine = false;

    if (EnsureMachineBackupFolder()) {
        path = MachineBackupPath();
        machine = true;
    }

    std::vector<uint8_t> blob = ProtectBackup(plain, machine ? CRYPTPROTECT_LOCAL_MACHINE : 0);
    if (blob.empty() && machine) {
        machine = false;
        blob = ProtectBackup(plain, 0);
    }
    if (blob.empty()) {
        error = L"Registry backup encryption failed: " + util::FormatWin32Error(GetLastError());
        return false;
    }

    std::ofstream out(path, std::ios::out | std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
        error = L"Cannot create registry backup at " + path;
        return false;
    }
    const uint32_t length = static_cast<uint32_t>(plain.size());
    const char* magic = machine ? kBackupMagicMachine : kBackupMagic;
    out.write(magic, sizeof(kBackupMagic));
    out.write(reinterpret_cast<const char*>(&length), sizeof(length));
    out.write(reinterpret_cast<const char*>(blob.data()), static_cast<std::streamsize>(blob.size()));
    if (!out.good()) {
        error = L"Registry backup write failed";
        return false;
    }
    return true;
}

/*
 * Upgrades a backup written by an earlier build: either it sits in the
 * executable folder, or it is sealed for the installing user. Both leave the
 * SYSTEM boot task unable to read the originals, which is why a temporary
 * identity came back with MachineGuid, ProductId and the rest still spoofed.
 */
void MigrateRegistryBackup()
{
    const std::wstring local = util::JoinPath(util::ExeDirectory(), L"backup.ini");
    const std::wstring machine = MachineBackupPath();

    for (const std::wstring& source : {machine, local}) {
        if (!util::FileExists(source)) {
            continue;
        }
        std::vector<uint8_t> file;
        if (!util::ReadAllBytes(source, file)) {
            continue;
        }
        std::string plain;
        if (!DecodeBackup(file, plain) || plain.empty()) {
            continue;
        }

        std::wstring error;
        if (!WriteEncryptedBackup(machine, plain, error)) {
            util::Logf(util::Level::Warn, L"  backup upgrade failed: %ls", error.c_str());
            return;
        }

        std::vector<uint8_t> check;
        std::string again;
        if (!util::ReadAllBytes(machine, check) || !DecodeBackup(check, again) ||
            again != plain) {
            return;
        }
        if (_wcsicmp(source.c_str(), machine.c_str()) != 0) {
            (VOID)DeleteFileW(source.c_str());
        }
        util::Log(util::Level::Info,
                  L"  registry backup upgraded: machine-scoped, readable at boot");
        return;
    }
}

} // namespace

bool ReadRawValue(const std::wstring& subkey, const std::wstring& value, DWORD& type,
                  std::vector<uint8_t>& data, bool& present, std::wstring& error)
{
    data.clear();
    type = 0;
    present = false;

    HKEY key = nullptr;
    LSTATUS status = RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.c_str(), 0,
                                   KEY_READ | KEY_WOW64_64KEY, &key);
    if (status == ERROR_FILE_NOT_FOUND) {
        error.clear();
        return true;
    }
    if (status != ERROR_SUCCESS) {
        error = L"RegOpenKeyEx(" + subkey + L") failed: " + util::FormatWin32Error(status);
        return false;
    }

    DWORD size = 0;
    status = RegQueryValueExW(key, value.c_str(), nullptr, &type, nullptr, &size);
    if (status == ERROR_FILE_NOT_FOUND) {
        RegCloseKey(key);
        error.clear();
        return true;
    }
    if (status != ERROR_SUCCESS) {
        RegCloseKey(key);
        error = L"RegQueryValueEx(" + subkey + L"\\" + value + L") failed: " +
                util::FormatWin32Error(status);
        return false;
    }

    data.resize(size == 0 ? 0 : size);
    if (size != 0) {
        status = RegQueryValueExW(key, value.c_str(), nullptr, &type, data.data(), &size);
    }
    RegCloseKey(key);

    if (status != ERROR_SUCCESS) {
        data.clear();
        error = L"RegQueryValueEx (second pass) failed: " + util::FormatWin32Error(status);
        return false;
    }
    data.resize(size);
    present = true;
    error.clear();
    return true;
}

bool WriteRawValue(const std::wstring& subkey, const std::wstring& value, DWORD type,
                   const std::vector<uint8_t>& data, std::wstring& error)
{
    HANDLE raw = nullptr;
    if (!OpenForWrite(subkey, raw, error)) {
        return false;
    }
    HKEY key = static_cast<HKEY>(raw);

    const LSTATUS status = RegSetValueExW(key, value.c_str(), 0, type,
                                          data.empty() ? nullptr : data.data(),
                                          static_cast<DWORD>(data.size()));
    RegCloseKey(key);
    if (status != ERROR_SUCCESS) {
        error = L"RegSetValueEx(" + subkey + L"\\" + value + L") failed: " +
                util::FormatWin32Error(status);
        return false;
    }
    error.clear();
    return true;
}

std::wstring ReadStringValue(const std::wstring& subkey, const std::wstring& value)
{
    DWORD type = 0;
    std::vector<uint8_t> data;
    bool present = false;
    std::wstring error;
    if (!ReadRawValue(subkey, value, type, data, present, error) || !present) {
        return L"";
    }
    if (type != REG_SZ && type != REG_EXPAND_SZ) {
        return L"";
    }
    return StringFromData(data);
}

uint32_t ReadDwordValue(const std::wstring& subkey, const std::wstring& value)
{
    DWORD type = 0;
    std::vector<uint8_t> data;
    bool present = false;
    std::wstring error;
    if (!ReadRawValue(subkey, value, type, data, present, error) || !present) {
        return 0;
    }
    if (type != REG_DWORD || data.size() < sizeof(uint32_t)) {
        return 0;
    }
    uint32_t result = 0;
    memcpy(&result, data.data(), sizeof(result));
    return result;
}

std::vector<uint8_t> MakeStringData(const std::wstring& text)
{
    std::vector<uint8_t> data((text.size() + 1) * sizeof(wchar_t), 0);
    if (!text.empty()) {
        memcpy(data.data(), text.data(), text.size() * sizeof(wchar_t));
    }
    return data;
}

std::vector<uint8_t> MakeDwordData(uint32_t value)
{
    std::vector<uint8_t> data(sizeof(value));
    memcpy(data.data(), &value, sizeof(value));
    return data;
}

std::wstring StringFromData(const std::vector<uint8_t>& data)
{
    if (data.size() < sizeof(wchar_t)) {
        return L"";
    }
    const size_t chars = data.size() / sizeof(wchar_t);
    std::wstring text(reinterpret_cast<const wchar_t*>(data.data()), chars);
    while (!text.empty() && text.back() == L'\0') {
        text.pop_back();
    }
    return text;
}

std::wstring RegistrySpoofer::BackupPath()
{
    const std::wstring machine = MachineBackupPath();
    if (util::FileExists(machine)) {
        return machine;
    }
    return util::JoinPath(util::ExeDirectory(), L"backup.ini");
}

bool RegistrySpoofer::BackupExists()
{
    return util::FileExists(BackupPath());
}

void RegistrySpoofer::TargetList(const Identity& identity,
                                 std::vector<std::pair<std::wstring, std::wstring>>& targets)
{
    targets.clear();
    targets.emplace_back(kCryptography, L"MachineGuid");
    targets.emplace_back(kCurrentVersion, L"ProductId");
    targets.emplace_back(kCurrentVersion, L"InstallDate");
    targets.emplace_back(kHwProfiles, L"HwProfileGuid");
    targets.emplace_back(kSqmClient, L"MachineId");
    targets.emplace_back(kWindowsUpdate, L"SusClientId");
    targets.emplace_back(kSystemInformation, L"ComputerHardwareId");
    targets.emplace_back(kSystemInformation, L"SystemManufacturer");
    targets.emplace_back(kSystemInformation, L"SystemProductName");
    targets.emplace_back(kSystemInformation, L"SystemSKU");
    targets.emplace_back(kSystemInformation, L"SystemVersion");
    targets.emplace_back(kComputerName, L"ComputerName");
    targets.emplace_back(kActiveComputerName, L"ComputerName");

    // Keep the identity referenced so the signature stays honest if the list
    // ever grows to depend on generated values.
    (void)identity;
}

/*
 * Every cached EDID blob, as (device-parameters-key, "EDID") pairs, so the
 * originals land in backup.ini and --restore can put them back. Monitors come
 * and go between runs, which is why this is enumerated, not stored.
 */
static void CollectEdidTargets(std::vector<std::pair<std::wstring, std::wstring>>& targets)
{
    const std::wstring root = L"SYSTEM\\CurrentControlSet\\Enum\\DISPLAY";
    std::wstring error;
    std::vector<std::wstring> monitors;
    if (!EnumChildKeys(root, monitors, error)) {
        return;
    }
    for (const std::wstring& monitor : monitors) {
        std::vector<std::wstring> instances;
        if (!EnumChildKeys(root + L"\\" + monitor, instances, error)) {
            continue;
        }
        for (const std::wstring& instance : instances) {
            targets.emplace_back(root + L"\\" + monitor + L"\\" + instance +
                                     L"\\Device Parameters",
                                 L"EDID");
        }
    }
}

bool RegistrySpoofer::Apply(const Identity& identity, bool dryRun, std::wstring& error)
{
    std::vector<std::pair<std::wstring, std::wstring>> targets;
    TargetList(identity, targets);
    CollectEdidTargets(targets);

    if (!captured_) {
        if (!BackupExists()) {
            for (const auto& target : targets) {
                RegSnapshotEntry entry;
                entry.subkey = target.first;
                entry.value = target.second;
                if (!ReadRawValue(entry.subkey, entry.value, entry.type, entry.data,
                                  entry.present, error)) {
                    return false;
                }
                /*
                 * An empty string is not an original: a value that was already
                 * blank when the snapshot was taken means the machine's own
                 * value was lost before this run. Storing it would hand the
                 * blank back on restore and wipe the spoofed value in place,
                 * which is how MachineGuid and ProductId ended up empty.
                 */
                if (entry.present && entry.data.empty() && entry.type == REG_SZ) {
                    util::Logf(util::Level::Warn,
                               L"  %ls\\%ls is empty on this machine; not recorded as an "
                               L"original",
                               util::Redact(entry.subkey).c_str(), util::Redact(entry.value).c_str());
                    continue;
                }
                snapshot_.push_back(std::move(entry));
            }

            if (!dryRun) {
                std::ostringstream body;
                body << "[backup]\nformat=2\ncount=" << snapshot_.size() << "\n";
                for (const RegSnapshotEntry& entry : snapshot_) {
                    const std::wstring subkey = EscapeColumns(entry.subkey);
                    const std::wstring value = EscapeColumns(entry.value);
                    const std::string hex = util::HexEncode(entry.data);
                    body << "entry=" << util::ToUtf8(subkey) << '\t' << util::ToUtf8(value)
                         << '\t' << entry.type << '\t' << (entry.present ? 1 : 0) << '\t'
                         << hex << '\n';
                }
                if (!WriteEncryptedBackup(RegistrySpoofer::BackupPath(), body.str(), error)) {
                    return false;
                }
            }
            captured_ = true;
        } else {
            util::Log(util::Level::Info,
                      L"Existing registry backup kept; originals were captured earlier.");
            if (!dryRun) {
                MigrateRegistryBackup();
            }
            captured_ = true;
        }
    }

    struct Write {
        const wchar_t* subkey;
        const wchar_t* value;
        DWORD type;
        std::vector<uint8_t> data;
    };

    const std::wstring machineGuid = util::ToWide(identity.machineGuid);
    const std::wstring productId = util::ToWide(identity.productId);

    std::vector<Write> writes;
    writes.push_back({kCryptography, L"MachineGuid", REG_SZ, MakeStringData(machineGuid)});
    writes.push_back({kCurrentVersion, L"ProductId", REG_SZ, MakeStringData(productId)});
    writes.push_back({kCurrentVersion, L"InstallDate", REG_DWORD,
                      MakeDwordData(identity.installDate)});
    writes.push_back({kHwProfiles, L"HwProfileGuid", REG_SZ,
                      MakeStringData(util::ToWide(identity.hwProfileGuid))});
    writes.push_back({kSqmClient, L"MachineId", REG_SZ,
                      MakeStringData(util::ToWide(identity.sqmMachineId))});
    writes.push_back({kWindowsUpdate, L"SusClientId", REG_SZ,
                      MakeStringData(util::ToWide(identity.susClientId))});
    writes.push_back({kSystemInformation, L"ComputerHardwareId", REG_SZ,
                      MakeStringData(util::ToWide(identity.computerHardwareId))});
    writes.push_back({kSystemInformation, L"SystemManufacturer", REG_SZ,
                      MakeStringData(util::ToWide(identity.systemManufacturer))});
    writes.push_back({kSystemInformation, L"SystemProductName", REG_SZ,
                      MakeStringData(util::ToWide(identity.systemProductName))});
    writes.push_back({kSystemInformation, L"SystemSKU", REG_SZ,
                      MakeStringData(util::ToWide(identity.systemSku))});
    writes.push_back({kSystemInformation, L"SystemVersion", REG_SZ,
                      MakeStringData(util::ToWide(identity.systemVersion))});
    writes.push_back({kComputerName, L"ComputerName", REG_SZ,
                      MakeStringData(util::ToWide(identity.computerName))});
    writes.push_back({kActiveComputerName, L"ComputerName", REG_SZ,
                      MakeStringData(util::ToWide(identity.computerName))});

    for (const Write& write : writes) {
        const std::wstring current = ReadStringValue(write.subkey, write.value);
        if (write.type == REG_DWORD) {
            const uint32_t value = ReadDwordValue(write.subkey, write.value);
            uint32_t wanted = 0;
            if (write.data.size() >= sizeof(wanted)) {
                memcpy(&wanted, write.data.data(), sizeof(wanted));
            }
            if (value == wanted) {
                continue;
            }
        } else if (current == StringFromData(write.data)) {
            continue;
        }

        if (dryRun) {
            util::Logf(util::Level::Info, L"  dry-run: would set %ls\\%ls", write.subkey,
                       write.value);
            continue;
        }
        if (!WriteRawValue(write.subkey, write.value, write.type, write.data, error)) {
            return false;
        }
        util::Logf(util::Level::Ok, L"  %ls = %ls", write.value,
                   write.type == REG_DWORD
                       ? std::to_wstring(identity.installDate).c_str()
                       : StringFromData(write.data).c_str());
    }

    util::Log(util::Level::Info, L"  compatibility: HARDWARE\\DESCRIPTION\\System\\BIOS");
    ApplyHardwareBios(identity, dryRun);

    util::Log(util::Level::Info, L"  compatibility: SYSTEM\\HardwareConfig");
    ApplyHardwareConfig(identity, dryRun);

    util::Log(util::Level::Info, L"  monitors: EDID serials");
    ApplyDisplayEdid(identity, dryRun);

    // Hostname is the one identity element that only lands after a reboot.
    const std::wstring hostName = util::ToWide(identity.computerName);
    if (!hostName.empty()) {
        wchar_t current[256]{};
        DWORD size = static_cast<DWORD>(std::size(current));
        if (GetComputerNameExW(ComputerNamePhysicalDnsHostname, current, &size) &&
            hostName == current) {
            util::Logf(util::Level::Info, L"  hostname already %ls", current);
        } else if (dryRun) {
            util::Logf(util::Level::Info, L"  dry-run: would rename host to %ls",
                       hostName.c_str());
        } else {
            if (!SetComputerNameExW(ComputerNamePhysicalDnsHostname, hostName.c_str())) {
                util::Logf(util::Level::Warn, L"  hostname rename failed: %ls (reboot pending?)",
                           util::FormatWin32Error(GetLastError()).c_str());
            } else {
                util::Logf(util::Level::Ok, L"  hostname scheduled: %ls (takes effect on reboot)",
                           hostName.c_str());
            }
        }
    }

    error.clear();
    return true;
}

bool RegistrySpoofer::ApplyHardwareBios(const Identity& identity, bool dryRun)
{
    const std::wstring key = L"HARDWARE\\DESCRIPTION\\System\\BIOS";

    const auto writeString = [&](const wchar_t* name, const std::string& value) {
        if (value.empty()) {
            return;
        }
        const std::wstring wide = util::ToWide(value);
        if (ReadStringValue(key, name) == wide) {
            return;
        }
        if (dryRun) {
            util::Logf(util::Level::Info, L"  dry-run: BIOS\\%ls = %ls", name, wide.c_str());
            return;
        }
        std::wstring error;
        if (!WriteRawValue(key, name, REG_SZ, MakeStringData(wide), error)) {
            util::Logf(util::Level::Warn, L"  %ls", error.c_str());
            return;
        }
        util::Logf(util::Level::Ok, L"  BIOS\\%ls = %ls", name, wide.c_str());
    };

    writeString(L"SystemManufacturer", identity.systemManufacturer);
    writeString(L"SystemProductName", identity.systemProductName);
    writeString(L"SystemVersion", identity.systemVersion);
    writeString(L"SystemFamily", identity.systemFamily);
    writeString(L"SystemSKU", identity.systemSku);
    writeString(L"BaseBoardManufacturer", identity.baseboardManufacturer);
    writeString(L"BaseBoardProduct", identity.baseboardProduct);
    writeString(L"BaseBoardVersion", identity.baseboardVersion);
    writeString(L"BIOSVendor", identity.biosVendor);
    writeString(L"BIOSVersion", identity.biosVersion);
    writeString(L"BIOSReleaseDate", identity.biosReleaseDate);

    if (!identity.biosVersion.empty()) {
        std::vector<uint8_t> multi = MakeStringData(util::ToWide(identity.biosVersion));
        multi.insert(multi.end(), sizeof(wchar_t), 0);
        if (dryRun) {
            util::Log(util::Level::Info, L"  dry-run: BIOS\\SystemBiosVersion (multi-sz)");
        } else {
            std::wstring error;
            if (!WriteRawValue(key, L"SystemBiosVersion", REG_MULTI_SZ, multi, error)) {
                util::Logf(util::Level::Warn, L"  %ls", error.c_str());
            }
        }
    }

    return true;
}

/*
 * HKLM\SYSTEM\HardwareConfig is the kernel's own copy of the SMBIOS strings:
 * every value from firmware, a GUID key name derived from that identity, and a
 * ComputerIds map holding the same text under a GUID hashed out of it. Anything
 * that fingerprints a machine through SetupAPI or WMI can reach it, and the
 * keys carry a deny ACE that fails even a permission read for an elevated
 * administrator - which is why writing through them needs SeRestorePrivilege
 * and REG_OPTION_BACKUP_RESTORE rather than a normal open.
 */
static bool EnablePrivilege(LPCWSTR name)
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        return false;
    }
    bool enabled = false;
    LUID luid{};
    if (LookupPrivilegeValueW(nullptr, name, &luid)) {
        TOKEN_PRIVILEGES privileges{};
        privileges.PrivilegeCount = 1;
        privileges.Privileges[0].Luid = luid;
        privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        SetLastError(ERROR_SUCCESS);
        if (AdjustTokenPrivileges(token, FALSE, &privileges, sizeof(privileges), nullptr,
                                  nullptr) &&
            GetLastError() == ERROR_SUCCESS) {
            enabled = true;
        }
    }
    CloseHandle(token);
    return enabled;
}

/* REG_OPTION_BACKUP_RESTORE ignores samDesired and the key's ACLs. */
static HKEY OpenIgnoringAcl(const std::wstring& subkey)
{
    HKEY key = nullptr;
    const LSTATUS status = RegCreateKeyExW(HKEY_LOCAL_MACHINE, subkey.c_str(), 0, nullptr,
                                           REG_OPTION_BACKUP_RESTORE, KEY_ALL_ACCESS, nullptr,
                                           &key, nullptr);
    return status == ERROR_SUCCESS ? key : nullptr;
}

struct KeyValue {
    std::wstring name;
    DWORD type = 0;
    std::vector<uint8_t> data;
};

static bool ReadKeyValues(HKEY key, std::vector<KeyValue>& values)
{
    values.clear();
    for (DWORD index = 0;; index++) {
        wchar_t name[512]{};
        DWORD nameLength = static_cast<DWORD>(std::size(name));
        DWORD type = 0;
        DWORD size = 0;
        LSTATUS status = RegEnumValueW(key, index, name, &nameLength, nullptr, &type, nullptr,
                                       &size);
        if (status == ERROR_NO_MORE_ITEMS) {
            return true;
        }
        if (status != ERROR_SUCCESS) {
            return false;
        }
        KeyValue value;
        value.name.assign(name, nameLength);
        value.type = type;
        value.data.resize(size);
        if (size != 0) {
            status = RegQueryValueExW(key, name, nullptr, &type, value.data.data(), &size);
            if (status != ERROR_SUCCESS) {
                return false;
            }
            value.data.resize(size);
        }
        values.push_back(std::move(value));
    }
}

static bool WriteKeyValue(HKEY key, const std::wstring& name, DWORD type,
                          const std::vector<uint8_t>& data)
{
    return RegSetValueExW(key, name.c_str(), 0, type, data.empty() ? nullptr : data.data(),
                          static_cast<DWORD>(data.size())) == ERROR_SUCCESS;
}

/*
 * ComputerIds keys its strings by a GUID hashed out of the string itself, so
 * replacing the text has to produce a matching name or the map contradicts
 * itself. FNV-1a over UTF-16 widened to 128 bits, stamped as a v4 GUID.
 */
static std::wstring GuidFromString(const std::wstring& text)
{
    uint64_t high = 0xCBF29CE484222325ull;
    uint64_t low = 0x9E3779B97F4A7C15ull;
    for (const wchar_t ch : text) {
        high = (high ^ static_cast<uint32_t>(ch)) * 0x100000001B3ull;
        low = (low + static_cast<uint32_t>(ch)) * 0xFF51AFD7ED558CCDull;
        low ^= low >> 29;
    }
    high ^= high >> 33;
    high *= 0xFF51AFD7ED558CCDull;
    high ^= high >> 33;
    low ^= low >> 31;
    low *= 0xC4CEB9FE1A85EC53ull;
    low ^= low >> 31;

    uint8_t bytes[16];
    for (int index = 0; index < 8; index++) {
        bytes[index] = static_cast<uint8_t>(high >> (8 * index));
        bytes[8 + index] = static_cast<uint8_t>(low >> (8 * index));
    }
    bytes[7] = static_cast<uint8_t>((bytes[7] & 0x0F) | 0x40);
    bytes[8] = static_cast<uint8_t>((bytes[8] & 0x3F) | 0x80);

    const uint32_t d1 = (static_cast<uint32_t>(bytes[0]) << 24) |
                        (static_cast<uint32_t>(bytes[1]) << 16) |
                        (static_cast<uint32_t>(bytes[2]) << 8) | bytes[3];
    const uint32_t d2 = (static_cast<uint32_t>(bytes[4]) << 8) | bytes[5];
    const uint32_t d3 = (static_cast<uint32_t>(bytes[6]) << 8) | bytes[7];

    wchar_t out[48]{};
    swprintf_s(out, L"{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", d1, d2, d3,
               bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
               bytes[15]);
    return out;
}

static std::wstring UpperAscii(std::string text)
{
    for (char& ch : text) {
        if (ch >= 'a' && ch <= 'z') {
            ch = static_cast<char>(ch - 'a' + 'A');
        }
    }
    return util::ToWide(text);
}

/*
 * The composite strings under ComputerIds are the identity tokens joined with
 * '&'. Rather than guess the combination rules, the tokens that actually
 * appear are the ones the key itself stores, so each one is swapped for its
 * profile counterpart - longest first, so a short token cannot eat part of a
 * longer one.
 */
static std::wstring RewriteComposite(const std::wstring& value,
                                    const std::vector<std::pair<std::wstring, std::wstring>>& map)
{
    std::wstring out = value;
    for (const auto& entry : map) {
        if (entry.first.empty() || entry.first == entry.second) {
            continue;
        }
        size_t at = 0;
        while ((at = out.find(entry.first, at)) != std::wstring::npos) {
            out.replace(at, entry.first.size(), entry.second);
            at += entry.second.size();
        }
    }
    return out;
}

bool RegistrySpoofer::ApplyHardwareConfig(const Identity& identity, bool dryRun)
{
    const std::wstring root = L"SYSTEM\\HardwareConfig";

    if (!EnablePrivilege(SE_RESTORE_NAME) || !EnablePrivilege(SE_BACKUP_NAME)) {
        util::Log(util::Level::Warn,
                  L"  SeRestorePrivilege is unavailable; HardwareConfig is left untouched");
        return false;
    }

    HKEY rootKey = OpenIgnoringAcl(root);
    if (rootKey == nullptr) {
        util::Logf(util::Level::Warn, L"  cannot open %ls", root.c_str());
        return false;
    }

    std::vector<std::wstring> children;
    for (DWORD index = 0;; index++) {
        wchar_t name[256]{};
        DWORD length = static_cast<DWORD>(std::size(name));
        const LSTATUS status = RegEnumKeyExW(rootKey, index, name, &length, nullptr, nullptr,
                                             nullptr, nullptr);
        if (status == ERROR_NO_MORE_ITEMS) {
            break;
        }
        if (status != ERROR_SUCCESS) {
            RegCloseKey(rootKey);
            return false;
        }
        children.emplace_back(name, length);
    }
    RegCloseKey(rootKey);

    if (children.empty()) {
        util::Log(util::Level::Info, L"  no HardwareConfig entries to rewrite");
        return true;
    }

    const std::wstring profileName = L"{" + UpperAscii(identity.systemUuid) + L"}";

    const std::vector<std::pair<const wchar_t*, std::wstring>> overrides = {
        {L"SystemManufacturer", util::ToWide(identity.systemManufacturer)},
        {L"SystemProductName", util::ToWide(identity.systemProductName)},
        {L"SystemVersion", util::ToWide(identity.systemVersion)},
        {L"SystemFamily", util::ToWide(identity.systemFamily)},
        {L"SystemSKU", util::ToWide(identity.systemSku)},
        {L"BaseBoardManufacturer", util::ToWide(identity.baseboardManufacturer)},
        {L"BaseBoardProduct", util::ToWide(identity.baseboardProduct)},
        {L"BIOSVendor", util::ToWide(identity.biosVendor)},
        {L"BIOSVersion", util::ToWide(identity.biosVersion)},
        {L"BIOSReleaseDate", util::ToWide(identity.biosReleaseDate)},
    };

    size_t rewritten = 0;
    bool sawProfile = false;

    for (const std::wstring& child : children) {
        const std::wstring source = root + L"\\" + child;
        HKEY sourceKey = OpenIgnoringAcl(source);
        if (sourceKey == nullptr) {
            continue;
        }

        std::vector<KeyValue> values;
        if (!ReadKeyValues(sourceKey, values)) {
            RegCloseKey(sourceKey);
            continue;
        }

        /* Swap each identity value for its profile counterpart, then rehash
           the composites with the pairs that actually appeared. */
        std::vector<std::pair<std::wstring, std::wstring>> mapping;
        for (const auto& entry : overrides) {
            const auto found = std::find_if(values.begin(), values.end(),
                                            [&](const KeyValue& value) {
                                                return value.name == entry.first;
                                            });
            if (found == values.end() || entry.second.empty()) {
                continue;
            }
            const std::wstring live = StringFromData(found->data);
            if (!live.empty()) {
                mapping.emplace_back(live, entry.second);
            }
        }
        std::stable_sort(mapping.begin(), mapping.end(),
                         [](const std::pair<std::wstring, std::wstring>& left,
                            const std::pair<std::wstring, std::wstring>& right) {
                             return left.first.size() > right.first.size();
                         });

        /* Current keeps its name: Windows addresses it by name, not by the
           identity GUID, so renaming it would break the reference. */
        const bool isGuidKey = child.size() > 2 && child.front() == L'{' && child.back() == L'}';
        std::wstring targetName = child;
        if (isGuidKey && child != profileName) {
            /*
             * The key the machine is currently using takes the profile's UUID.
             * Any older configuration keeps a distinct name, hashed from its
             * own so the two never collide, but its strings are rewritten
             * too: they point at the same board.
             */
            const std::wstring current = ReadStringValue(root, L"LastConfig");
            targetName = util::SameId(current, child) ? profileName
                                                      : GuidFromString(child + profileName);
        } else if (isGuidKey) {
            sawProfile = true;
        }
        const std::wstring target = root + L"\\" + targetName;

        if (dryRun) {
            util::Logf(util::Level::Info, L"  dry-run: would rebuild HardwareConfig\\%ls", child.c_str());
            RegCloseKey(sourceKey);
            continue;
        }

        HKEY targetKey = OpenIgnoringAcl(target);
        if (targetKey == nullptr) {
            RegCloseKey(sourceKey);
            continue;
        }

        for (const auto& entry : overrides) {
            if (entry.second.empty()) {
                continue;
            }
            std::vector<uint8_t> data = MakeStringData(entry.second);
            if (!WriteKeyValue(targetKey, entry.first, REG_SZ, data)) {
                util::Logf(util::Level::Warn, L"  HardwareConfig\\%ls\\%ls not written", child.c_str(),
                           entry.first);
            }
        }

        /* SystemBiosVersion carries the vendor string plus a fixed AMI tag in
           this firmware's own format; the version and vendor inside it change
           with the profile even when the tag does not. */
        {
            const std::wstring version = util::ToWide(identity.biosVersion);
            const std::wstring vendor = util::ToWide(identity.biosVendor);
            if (!version.empty()) {
                std::wstring tag = vendor;
                for (wchar_t& ch : tag) {
                    ch = static_cast<wchar_t>(towupper(ch));
                }
                if (tag.size() > 6) {
                    tag.resize(6);
                }
                const std::wstring composite =
                    tag + L" - 1072009 " + version + L" " + vendor + L" - 50011";
                WriteKeyValue(targetKey, L"SystemBiosVersion", REG_SZ, MakeStringData(composite));
            }
        }

        /* Rebuild the two identity maps under the target key. */
        for (const wchar_t* mapName : {L"ComputerIds", L"ProductIds"}) {
            const std::wstring sourceMap = source + L"\\" + mapName;
            HKEY mapKey = OpenIgnoringAcl(sourceMap);
            if (mapKey == nullptr) {
                continue;
            }
            std::vector<KeyValue> mapValues;
            const bool read = ReadKeyValues(mapKey, mapValues);
            RegCloseKey(mapKey);
            if (!read) {
                continue;
            }

            RegDeleteTreeW(targetKey, mapName);
            HKEY targetMap = nullptr;
            if (RegCreateKeyExW(targetKey, mapName, 0, nullptr, REG_OPTION_NON_VOLATILE,
                                KEY_ALL_ACCESS, nullptr, &targetMap, nullptr) != ERROR_SUCCESS) {
                continue;
            }

            for (const KeyValue& entry : mapValues) {
                std::wstring name = entry.name;
                std::wstring data = entry.data.empty() ? std::wstring() : StringFromData(entry.data);
                std::wstring suffix;
                if (name.size() > 7 && name.compare(name.size() - 7, 7, L"_amd64") == 0) {
                    suffix = L"_amd64";
                    name.resize(name.size() - 7);
                }
                if (wcscmp(mapName, L"ComputerIds") == 0) {
                    data = RewriteComposite(data, mapping);
                    name = GuidFromString(data);
                } else {
                    name = GuidFromString(RewriteComposite(name, mapping));
                }
                WriteKeyValue(targetMap, name + suffix, entry.type,
                              data.empty() ? std::vector<uint8_t>() : MakeStringData(data));
            }
            RegCloseKey(targetMap);
        }

        RegCloseKey(targetKey);
        RegCloseKey(sourceKey);

        if (targetName != child) {
            if (RegDeleteTreeW(HKEY_LOCAL_MACHINE, source.c_str()) != ERROR_SUCCESS) {
                util::Logf(util::Level::Warn, L"  HardwareConfig\\%ls could not be removed", child.c_str());
            } else {
                util::Logf(util::Level::Ok, L"  HardwareConfig\\%ls -> %ls", child.c_str(),
                           targetName.c_str());
            }
        } else {
            util::Logf(util::Level::Ok, L"  HardwareConfig\\%ls rewritten", child.c_str());
        }
        rewritten++;
    }

    if (rewritten != 0) {
        HKEY handle = OpenIgnoringAcl(root);
        if (handle != nullptr) {
            std::vector<uint8_t> data = MakeStringData(profileName);
            WriteKeyValue(handle, L"LastConfig", REG_SZ, data);
            RegCloseKey(handle);
        }
    }

    if (util::Verbose()) {
        util::Logf(util::Level::Info, L"  hardwareconfig: %zu entries, profile key %ls", rewritten,
                   sawProfile ? L"present" : L"created");
    }
    return true;
}

bool RegistrySpoofer::ApplyDisplayEdid(const Identity& identity, bool dryRun)
{
    const std::wstring root = L"SYSTEM\\CurrentControlSet\\Enum\\DISPLAY";
    std::wstring error;
    std::vector<std::wstring> monitors;
    if (!EnumChildKeys(root, monitors, error)) {
        util::Logf(util::Level::Warn, L"  %ls", error.c_str());
        return false;
    }

    size_t patched = 0;
    /*
     * The index for the derived serial must count every blob that exists, not
     * only the ones that end up written: Verify numbers them that way, and a
     * skipping counter made the two sides disagree about which monitor was
     * which.
     */
    size_t seen = 0;
    size_t instancesSeen = 0;
    for (const std::wstring& monitor : monitors) {
        std::vector<std::wstring> instances;
        if (!EnumChildKeys(root + L"\\" + monitor, instances, error)) {
            if (util::Verbose() && !error.empty()) {
                util::Logf(util::Level::Warn, L"  %ls", error.c_str());
            }
            continue;
        }
        for (const std::wstring& instance : instances) {
            instancesSeen++;
            const std::wstring key =
                root + L"\\" + monitor + L"\\" + instance + L"\\Device Parameters";
            DWORD type = 0;
            std::vector<uint8_t> edid;
            bool present = false;
            if (!ReadRawValue(key, L"EDID", type, edid, present, error) || !present ||
                type != REG_BINARY || edid.size() < 128) {
                if (util::Verbose() && !error.empty()) {
                    util::Logf(util::Level::Warn, L"  %ls", error.c_str());
                }
                continue;
            }

            const uint32_t serial = DeriveEdidSerial(identity.seed, monitor, seen);
            seen++;
            if (edid[12] == static_cast<uint8_t>(serial) &&
                edid[13] == static_cast<uint8_t>(serial >> 8) &&
                edid[14] == static_cast<uint8_t>(serial >> 16) &&
                edid[15] == static_cast<uint8_t>(serial >> 24)) {
                continue;
            }
            edid[12] = static_cast<uint8_t>(serial);
            edid[13] = static_cast<uint8_t>(serial >> 8);
            edid[14] = static_cast<uint8_t>(serial >> 16);
            edid[15] = static_cast<uint8_t>(serial >> 24);
            ResealEdid(edid);

            if (dryRun) {
                util::Logf(util::Level::Info, L"  dry-run: EDID %ls\\%ls serial %08lX",
                           monitor.c_str(), instance.c_str(), serial);
                patched++;
                continue;
            }
            if (!WriteRawValue(key, L"EDID", REG_BINARY, edid, error)) {
                util::Logf(util::Level::Warn, L"  %ls", error.c_str());
                continue;
            }
            util::Logf(util::Level::Ok, L"  EDID %ls serial %08lX", monitor.c_str(), serial);
            patched++;
        }
    }

    if (util::Verbose()) {
        util::Logf(util::Level::Info,
                   L"  edid scan: %zu family, %zu instance, %zu blob, %zu patched",
                   monitors.size(), instancesSeen, seen, patched);
    }
    if (patched == 0) {
        util::Log(util::Level::Info, L"  no monitor EDID to change");
    }
    return true;
}

bool RegistrySpoofer::Restore(bool dryRun, std::wstring& error)
{
    if (!util::FileExists(RegistrySpoofer::BackupPath())) {
        util::Log(util::Level::Info, L"No registry backup present; nothing to restore.");
        error.clear();
        return true;
    }

    std::vector<uint8_t> file;
    if (!util::ReadAllBytes(RegistrySpoofer::BackupPath(), file)) {
        error = L"Cannot read registry backup";
        return false;
    }

    std::string backupText;
    if (!DecodeBackup(file, backupText)) {
        error = L"Registry backup cannot be decrypted by this account";
        return false;
    }

    std::istringstream in(backupText);
    std::string line;
    size_t restored = 0;
    while (std::getline(in, line)) {
        line = util::TrimAscii(line);
        if (line.rfind("entry=", 0) != 0) {
            continue;
        }
        const std::string payload = line.substr(6);
        std::vector<std::string> fields;
        std::string current;
        for (char ch : payload) {
            if (ch == '\t') {
                fields.push_back(current);
                current.clear();
            } else {
                current.push_back(ch);
            }
        }
        fields.push_back(current);
        if (fields.size() < 5) {
            continue;
        }

        const std::wstring subkey = util::ToWide(fields[0]);
        const std::wstring value = util::ToWide(fields[1]);
        const DWORD type = static_cast<DWORD>(std::strtoul(fields[2].c_str(), nullptr, 10));
        const bool present = fields[3] == "1";
        const std::vector<uint8_t> data = util::HexDecode(fields[4]);

        if (!present) {
            continue;
        }
        /* A stored empty string is not an original: putting it back blanked
           MachineGuid and ProductId instead of restoring them. */
        if (type == REG_SZ && data.empty()) {
            util::Logf(util::Level::Warn,
                       L"  %ls: no original was captured, left alone", value.c_str());
            continue;
        }
        if (dryRun) {
            util::Logf(util::Level::Info, L"  dry-run: would restore %ls\\%ls", subkey.c_str(),
                       value.c_str());
            restored++;
            continue;
        }
        if (!WriteRawValue(subkey, value, type, data, error)) {
            return false;
        }
        /*
         * The value written here is the machine's true one. It goes into the
         * log masked, same rule as verification: shape, never bytes.
         */
        const std::wstring original =
            type == REG_DWORD && data.size() >= sizeof(uint32_t)
                ? util::RedactHex32(*reinterpret_cast<const uint32_t*>(data.data()))
                : util::Redact(StringFromData(data));
        util::Logf(util::Level::Ok, L"  restored %ls -> %ls  %ls", value.c_str(),
                   original.c_str(), util::RealTag().c_str());
        restored++;
    }

    if (!dryRun) {
        DeleteFileW(RegistrySpoofer::BackupPath().c_str());
    }
    util::Logf(util::Level::Ok, L"Registry values restored: %zu", restored);
    error.clear();
    return true;
}

bool RegistrySpoofer::Verify(const Identity& identity,
                             std::vector<std::wstring>& problems,
                             size_t* maskedValues)
{
    problems.clear();
    size_t masked = 0;
    size_t matched = 0;

    /*
     * A live value that is not the profile value is the machine's real one.
     * It never leaves this process in clear text: the log gets the shape,
     * not the bytes.
     */
    const auto check = [&problems, &masked, &matched](const wchar_t* label,
                                                      const std::wstring& live,
                                                      const std::wstring& expected) {
        if (live.empty() && expected.empty()) {
            return;
        }
        if (util::SameId(live, expected)) {
            matched++;
            return;
        }
        if (live.empty()) {
            problems.push_back(std::wstring(label) + L" is not set");
            return;
        }
        masked++;
        problems.push_back(std::wstring(label) + L" reads " + util::Redact(live) + L"  " +
                           util::RealTag());
    };

    check(L"MachineGuid", ReadStringValue(kCryptography, L"MachineGuid"),
          util::ToWide(identity.machineGuid));
    check(L"ProductId", ReadStringValue(kCurrentVersion, L"ProductId"),
          util::ToWide(identity.productId));
    check(L"HwProfileGuid", ReadStringValue(kHwProfiles, L"HwProfileGuid"),
          util::ToWide(identity.hwProfileGuid));
    check(L"SQMClient MachineId", ReadStringValue(kSqmClient, L"MachineId"),
          util::ToWide(identity.sqmMachineId));
    check(L"WindowsUpdate SusClientId", ReadStringValue(kWindowsUpdate, L"SusClientId"),
          util::ToWide(identity.susClientId));
    check(L"ComputerHardwareId", ReadStringValue(kSystemInformation, L"ComputerHardwareId"),
          util::ToWide(identity.computerHardwareId));
    check(L"SystemInformation manufacturer",
          ReadStringValue(kSystemInformation, L"SystemManufacturer"),
          util::ToWide(identity.systemManufacturer));
    check(L"SystemInformation product", ReadStringValue(kSystemInformation, L"SystemProductName"),
          util::ToWide(identity.systemProductName));
    check(L"SystemInformation sku", ReadStringValue(kSystemInformation, L"SystemSKU"),
          util::ToWide(identity.systemSku));
    check(L"SystemInformation version", ReadStringValue(kSystemInformation, L"SystemVersion"),
          util::ToWide(identity.systemVersion));
    check(L"ComputerName", ReadStringValue(kComputerName, L"ComputerName"),
          util::ToWide(identity.computerName));
    check(L"ActiveComputerName", ReadStringValue(kActiveComputerName, L"ComputerName"),
          util::ToWide(identity.computerName));

    const uint32_t installDate = ReadDwordValue(kCurrentVersion, L"InstallDate");
    if (installDate != identity.installDate) {
        masked++;
        problems.push_back(L"InstallDate differs from the profile  " + util::RealTag());
    } else {
        matched++;
    }

    /* The BIOS key is rebuilt from firmware every boot; user mode can only
       mirror it, so a real value here means the driver did not rewrite the
       table on this boot. */
    const std::wstring biosKey = L"HARDWARE\\DESCRIPTION\\System\\BIOS";
    check(L"BIOS SystemProductName", ReadStringValue(biosKey, L"SystemProductName"),
          util::ToWide(identity.systemProductName));
    check(L"BIOS BaseBoardProduct", ReadStringValue(biosKey, L"BaseBoardProduct"),
          util::ToWide(identity.baseboardProduct));
    check(L"BIOS BIOSVersion", ReadStringValue(biosKey, L"BIOSVersion"),
          util::ToWide(identity.biosVersion));

    /* HardwareConfig is the kernel's own copy of the same strings. It is
       rewritten in place under a key named for the system UUID, so both the
       values and the key name are readable fingerprints. */
    const std::wstring configKey = L"SYSTEM\\HardwareConfig\\Current";
    check(L"HardwareConfig manufacturer", ReadStringValue(configKey, L"SystemManufacturer"),
          util::ToWide(identity.systemManufacturer));
    check(L"HardwareConfig product", ReadStringValue(configKey, L"SystemProductName"),
          util::ToWide(identity.systemProductName));
    check(L"HardwareConfig baseboard", ReadStringValue(configKey, L"BaseBoardProduct"),
          util::ToWide(identity.baseboardProduct));
    check(L"HardwareConfig BIOSVendor", ReadStringValue(configKey, L"BIOSVendor"),
          util::ToWide(identity.biosVendor));
    check(L"HardwareConfig LastConfig", ReadStringValue(L"SYSTEM\\HardwareConfig", L"LastConfig"),
          L"{" + UpperAscii(identity.systemUuid) + L"}");

    /* Monitor EDID serial, same enumeration order as ApplyDisplayEdid. */
    const std::wstring edidRoot = L"SYSTEM\\CurrentControlSet\\Enum\\DISPLAY";
    std::wstring error;
    std::vector<std::wstring> monitors;
    if (EnumChildKeys(edidRoot, monitors, error)) {
        size_t valid = 0;
        for (const std::wstring& monitor : monitors) {
            std::vector<std::wstring> instances;
            if (!EnumChildKeys(edidRoot + L"\\" + monitor, instances, error)) {
                continue;
            }
            for (const std::wstring& instance : instances) {
                const std::wstring key =
                    edidRoot + L"\\" + monitor + L"\\" + instance + L"\\Device Parameters";
                DWORD type = 0;
                std::vector<uint8_t> edid;
                bool present = false;
                if (!ReadRawValue(key, L"EDID", type, edid, present, error) || !present ||
                    type != REG_BINARY || edid.size() < 128) {
                    continue;
                }
                const uint32_t live = static_cast<uint32_t>(edid[12]) |
                                      (static_cast<uint32_t>(edid[13]) << 8) |
                                      (static_cast<uint32_t>(edid[14]) << 16) |
                                      (static_cast<uint32_t>(edid[15]) << 24);
                const uint32_t expected = DeriveEdidSerial(identity.seed, monitor, valid);
                valid++;
                if (live != expected) {
                    masked++;
                    problems.push_back(L"EDID " + monitor + L" serial " +
                                       util::RedactHex32(live) + L"  " + util::RealTag());
                } else {
                    matched++;
                }
            }
        }
    }

    if (matched > 0) {
        util::Logf(util::Level::Info, L"  registry: %zu value(s) read back as the profile",
                   matched);
    }
    if (maskedValues != nullptr) {
        *maskedValues = masked;
    }
    return problems.empty();
}
