#include "driver_client.h"

#include "util.h"

#include <winioctl.h>

#include <vector>

namespace {

constexpr wchar_t kServiceName[] = HWID_SERVICE_NAME;
constexpr wchar_t kServiceDisplayName[] = L"Storage Helper Filter";
/*
 * Load order matters more than anything else here: the boot sector that
 * carries each volume serial is read and cached when volumes mount, so the
 * filter has to be in the disk stack before that happens. Boot Bus Extender
 * is the earliest group a filter like this can sit in.
 */
constexpr wchar_t kBootGroup[] = L"Boot Bus Extender";

struct ScHandle {
    SC_HANDLE handle = nullptr;
    ~ScHandle()
    {
        if (handle != nullptr) {
            CloseServiceHandle(handle);
        }
    }
};

std::wstring NtPath(const std::wstring& path)
{
    if (path.rfind(L"\\??\\", 0) == 0) {
        return path;
    }
    return L"\\??\\" + path;
}

std::wstring InstalledDriverPath()
{
    wchar_t systemDir[MAX_PATH]{};
    const UINT length = GetSystemDirectoryW(systemDir, static_cast<UINT>(std::size(systemDir)));
    if (length == 0 || length >= std::size(systemDir)) {
        return HWID_DRIVER_FILE;
    }
    return std::wstring(systemDir) + L"\\drivers\\" + HWID_DRIVER_FILE;
}

/*
 * Puts the new image in place. Three outcomes:
 *   - copied now
 *   - copied after stopping the running instance
 *   - scheduled to replace at the next boot, because the loaded image will
 *     not release the file and a wedged service is worse than a reboot
 */
bool InstallImage(const std::wstring& driverPath, bool& deferred, std::wstring& error)
{
    deferred = false;
    const std::wstring installedPath = InstalledDriverPath();
    if (_wcsicmp(installedPath.c_str(), driverPath.c_str()) == 0) {
        return true;
    }
    if (CopyFileW(driverPath.c_str(), installedPath.c_str(), FALSE)) {
        return true;
    }

    const DWORD copyError = GetLastError();
    if (copyError != ERROR_SHARING_VIOLATION && copyError != ERROR_ACCESS_DENIED &&
        copyError != ERROR_USER_MAPPED_FILE) {
        error = L"Cannot copy the driver to " + installedPath + L": " +
                util::FormatWin32Error(copyError);
        return false;
    }

    /*
     * Deliberately no stop attempt here. A filter driver with attached
     * volumes does not unload, so trying leaves the service wedged in
     * STOP_PENDING and takes the control device down with it - the session
     * loses every kernel surface and the copy still fails. Staging for the
     * boot is the only path that works, and it costs one reboot.
     */

    /*
     * The kernel still owns the image. Stage it beside the live one and let
     * the boot replace it: PendingFileRenameOperations runs before any driver
     * loads, so the next boot starts on the new binary with no user action.
     */
    const std::wstring staged = installedPath + L".new";
    if (!CopyFileW(driverPath.c_str(), staged.c_str(), FALSE)) {
        error = L"Cannot stage the new driver at " + staged + L": " +
                util::FormatWin32Error(GetLastError());
        return false;
    }
    if (!MoveFileExW(staged.c_str(), installedPath.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_DELAY_UNTIL_REBOOT)) {
        error = L"Cannot schedule the driver replacement: " +
                util::FormatWin32Error(GetLastError());
        (VOID)DeleteFileW(staged.c_str());
        return false;
    }
    deferred = true;
    error.clear();
    return true;
}

bool StartServiceHandle(SC_HANDLE service, DWORD& errorCode)
{
    if (StartServiceW(service, 0, nullptr)) {
        return true;
    }
    errorCode = GetLastError();
    if (errorCode == ERROR_SERVICE_ALREADY_RUNNING) {
        return true;
    }
    return false;
}

/*
 * Why the kernel refused the image, in terms that say what to do next. None
 * of these paths touch boot configuration: the tool never trades machine
 * safety for a load.
 */
std::wstring LoadAdvice(DWORD startError)
{
    if (startError == ERROR_INVALID_IMAGE_HASH) {
        if (util::SecureBootEnabled()) {
            return L". Secure Boot is on, so firmware accepts only a Microsoft-signed image. This "
                   L"build carries a local test signature; have it attestation-signed to load "
                   L"here. Nothing was left installed and boot configuration was not touched.";
        }
        return L". Test signing is off, so Windows refuses the local signature. Enable it yourself "
               L"with 'bcdedit /set testsigning on' and reboot - this tool will not change boot "
               L"policy. Nothing was left installed.";
    }
    if (startError == ERROR_DRIVER_BLOCKED) {
        return L". Memory Integrity or the driver blocklist refused the image. Nothing was left "
               L"installed.";
    }
    if (startError == ERROR_ACCESS_DENIED) {
        return L". Administrator rights are required to load a kernel service.";
    }
    return L".";
}

/*
 * FltRegisterFilter refuses a filter that has no altitude, and the altitude is
 * not in the code: the filter manager reads it from the service's Instances
 * key, the same block an INF would install. Live minifilters sit in
 * 370000-389999; the driver stamps itself there so registration succeeds
 * without an INF.
 */
void WriteFilterInstances(std::wstring& error)
{
    const std::wstring base = std::wstring(L"SYSTEM\\CurrentControlSet\\Services\\") +
                              kServiceName + L"\\Instances";
    const std::wstring instance = base + L"\\" + kServiceName + L" Instance";

    HKEY key = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, base.c_str(), 0, nullptr, 0, KEY_WRITE, nullptr, &key,
                        nullptr) != ERROR_SUCCESS) {
        error = L"Cannot create the filter Instances key: " + util::FormatWin32Error(GetLastError());
        return;
    }
    const wchar_t instanceName[] = L"StorHlp Instance";
    (VOID)RegSetValueExW(key, L"DefaultInstance", 0, REG_SZ,
                         reinterpret_cast<const BYTE*>(instanceName),
                         sizeof(instanceName) - sizeof(wchar_t));
    RegCloseKey(key);

    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, instance.c_str(), 0, nullptr, 0, KEY_WRITE, nullptr,
                        &key, nullptr) != ERROR_SUCCESS) {
        error = L"Cannot create the filter instance key: " + util::FormatWin32Error(GetLastError());
        return;
    }
    const wchar_t altitude[] = L"370130";
    (VOID)RegSetValueExW(key, L"Altitude", 0, REG_SZ,
                         reinterpret_cast<const BYTE*>(altitude),
                         sizeof(altitude) - sizeof(wchar_t));
    const DWORD flags = 0;
    (VOID)RegSetValueExW(key, L"Flags", 0, REG_DWORD,
                         reinterpret_cast<const BYTE*>(&flags), sizeof(flags));
    RegCloseKey(key);
    error.clear();
}

} // namespace

DriverClient::~DriverClient()
{
    Close();
}

bool DriverClient::InstallAndStart(const std::wstring& driverPath, DWORD startType,
                                   std::wstring& error)
{
    if (!util::FileExists(driverPath)) {
        error = L"Driver file not found: " + driverPath;
        return false;
    }

    /*
     * The service must not point at a user profile folder: perma mode starts
     * this driver before anyone logs in, and a path that moves breaks boot
     * load silently. Copy it where every other kernel driver lives.
     */
    const std::wstring installedPath = InstalledDriverPath();
    const bool copied = _wcsicmp(installedPath.c_str(), driverPath.c_str()) != 0;
    bool imageDeferred = false;
    if (copied) {
        if (!InstallImage(driverPath, imageDeferred, error)) {
            return false;
        }
        if (imageDeferred) {
            util::Log(util::Level::Warn,
                      L"  the loaded driver image cannot be replaced in this session");
            util::Log(util::Level::Info,
                      L"  new image staged; the boot swaps it in before any driver loads");
        }
    }

    ScHandle scm;
    scm.handle = OpenSCManagerW(nullptr, nullptr,
                                SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE);
    if (scm.handle == nullptr) {
        error = L"OpenSCManager failed: " + util::FormatWin32Error(GetLastError());
        return false;
    }

    const std::wstring imagePath = NtPath(installedPath);

    /*
     * The image is put on trial at DEMAND_START. AUTO_START is written only
     * after the kernel accepts it, so an image firmware would refuse can
     * never end up sitting in the boot path. On any failure the service and
     * the copied file are removed, leaving the machine as it was found.
     */
    ScHandle service;
    service.handle = CreateServiceW(
        scm.handle, kServiceName, kServiceDisplayName,
        SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS | SERVICE_CHANGE_CONFIG | DELETE,
        SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL,
        imagePath.c_str(), kBootGroup, nullptr, nullptr, nullptr, nullptr);

    if (service.handle == nullptr) {
        const DWORD createError = GetLastError();
        if (createError != ERROR_SERVICE_EXISTS && createError != ERROR_SERVICE_MARKED_FOR_DELETE) {
            error = L"CreateService failed: " + util::FormatWin32Error(createError);
            return false;
        }

        service.handle = OpenServiceW(scm.handle, kServiceName,
                                      SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS |
                                          SERVICE_CHANGE_CONFIG | DELETE);
        if (service.handle == nullptr) {
            error = L"OpenService failed: " + util::FormatWin32Error(GetLastError());
            return false;
        }

        if (!ChangeServiceConfigW(service.handle, SERVICE_NO_CHANGE, SERVICE_DEMAND_START,
                                  SERVICE_NO_CHANGE, imagePath.c_str(), kBootGroup, nullptr,
                                  nullptr, nullptr, nullptr, nullptr)) {
            error = L"ChangeServiceConfig failed: " + util::FormatWin32Error(GetLastError());
            return false;
        }
    }

    const auto rollback = [&]() {
        (void)DeleteService(service.handle);
        if (copied) {
            (VOID)DeleteFileW(installedPath.c_str());
        }
    };

    /* Must exist before the driver loads, or the volume-info minifilter never
       registers and volume serial queries keep returning the firmware value. */
    {
        std::wstring instanceError;
        WriteFilterInstances(instanceError);
        if (!instanceError.empty()) {
            util::Logf(util::Level::Warn, L"  %ls", instanceError.c_str());
        }
    }

    if (imageDeferred) {
        /*
         * The old image is still the one in memory. Starting here would
         * succeed against it and change nothing, which reads as a successful
         * update while the new code is not running. Leave the service armed
         * for the boot instead and say what happened.
         */
        if (startType == SERVICE_AUTO_START &&
            !ChangeServiceConfigW(service.handle, SERVICE_NO_CHANGE, SERVICE_AUTO_START,
                                  SERVICE_NO_CHANGE, nullptr, nullptr, nullptr, nullptr, nullptr,
                                  nullptr, nullptr)) {
            error = L"Could not arm the service for boot: " +
                    util::FormatWin32Error(GetLastError());
            return false;
        }
        error.clear();
        return true;
    }

    DWORD startError = ERROR_SUCCESS;
    if (!StartServiceHandle(service.handle, startError)) {
        if (startError == ERROR_SERVICE_DISABLED) {
            (void)ChangeServiceConfigW(service.handle, SERVICE_NO_CHANGE, SERVICE_DEMAND_START,
                                       SERVICE_NO_CHANGE, nullptr, nullptr, nullptr, nullptr,
                                       nullptr, nullptr, nullptr);
            if (!StartServiceHandle(service.handle, startError)) {
                error = L"StartService failed: " + util::FormatWin32Error(startError) +
                        LoadAdvice(startError);
                rollback();
                return false;
            }
        } else {
            error = L"StartService failed: " + util::FormatWin32Error(startError) +
                    LoadAdvice(startError);
            rollback();
            return false;
        }
    }

    if (startType == SERVICE_AUTO_START) {
        if (!ChangeServiceConfigW(service.handle, SERVICE_NO_CHANGE, SERVICE_AUTO_START,
                                  SERVICE_NO_CHANGE, nullptr, nullptr, nullptr, nullptr, nullptr,
                                  nullptr, nullptr)) {
            error = L"The driver loaded but could not be armed for boot: " +
                    util::FormatWin32Error(GetLastError());
            return false;
        }
    }

    error.clear();
    return true;
}

namespace {

/* \Registry\Machine\SYSTEM\CurrentControlSet\Services\<name>\Parameters */
std::wstring ParametersKeyPath()
{
    return std::wstring(L"SYSTEM\\CurrentControlSet\\Services\\") + kServiceName +
           L"\\Parameters";
}

bool WritePersistedConfig(const HWID_CONFIG& config, std::wstring& error)
{
    HKEY key = nullptr;
    const LONG created = RegCreateKeyExW(HKEY_LOCAL_MACHINE, ParametersKeyPath().c_str(), 0,
                                         nullptr, REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, nullptr,
                                         &key, nullptr);
    if (created != ERROR_SUCCESS) {
        error = L"Cannot open the service Parameters key: " +
                util::FormatWin32Error(static_cast<DWORD>(created));
        return false;
    }
    const LONG written = RegSetValueExW(key, L"Config", 0, REG_BINARY,
                                        reinterpret_cast<const BYTE*>(&config), sizeof(config));
    RegCloseKey(key);
    if (written != ERROR_SUCCESS) {
        error = L"Cannot store the driver config: " +
                util::FormatWin32Error(static_cast<DWORD>(written));
        return false;
    }
    error.clear();
    return true;
}

} // namespace

bool DriverClient::StageForNextBoot(const std::wstring& driverPath, const HWID_CONFIG& config,
                                    std::wstring& error)
{
    if (!util::FileExists(driverPath)) {
        error = L"Driver file not found: " + driverPath;
        return false;
    }

    const std::wstring installedPath = InstalledDriverPath();
    if (_wcsicmp(installedPath.c_str(), driverPath.c_str()) != 0 &&
        !CopyFileW(driverPath.c_str(), installedPath.c_str(), FALSE)) {
        error = L"Cannot copy the driver to " + installedPath + L": " +
                util::FormatWin32Error(GetLastError());
        return false;
    }

    ScHandle scm;
    scm.handle = OpenSCManagerW(nullptr, nullptr,
                                SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE);
    if (scm.handle == nullptr) {
        error = L"OpenSCManager failed: " + util::FormatWin32Error(GetLastError());
        return false;
    }

    const std::wstring imagePath = NtPath(installedPath);
    ScHandle service;
    service.handle = CreateServiceW(
        scm.handle, kServiceName, kServiceDisplayName,
        SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS | SERVICE_CHANGE_CONFIG | DELETE,
        SERVICE_KERNEL_DRIVER, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, imagePath.c_str(),
        kBootGroup, nullptr, nullptr, nullptr, nullptr);

    if (service.handle == nullptr) {
        const DWORD createError = GetLastError();
        if (createError != ERROR_SERVICE_EXISTS && createError != ERROR_SERVICE_MARKED_FOR_DELETE) {
            error = L"CreateService failed: " + util::FormatWin32Error(createError);
            return false;
        }
        service.handle = OpenServiceW(scm.handle, kServiceName,
                                      SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS |
                                          SERVICE_CHANGE_CONFIG | DELETE);
        if (service.handle == nullptr) {
            error = L"OpenService failed: " + util::FormatWin32Error(GetLastError());
            return false;
        }
        if (!ChangeServiceConfigW(service.handle, SERVICE_NO_CHANGE, SERVICE_AUTO_START,
                                  SERVICE_NO_CHANGE, imagePath.c_str(), kBootGroup, nullptr,
                                  nullptr, nullptr, nullptr, nullptr)) {
            error = L"ChangeServiceConfig failed: " + util::FormatWin32Error(GetLastError());
            return false;
        }
    }

    if (!WritePersistedConfig(config, error)) {
        (void)DeleteService(service.handle);
        if (_wcsicmp(installedPath.c_str(), driverPath.c_str()) != 0) {
            (VOID)DeleteFileW(installedPath.c_str());
        }
        return false;
    }

    error.clear();
    return true;
}

bool DriverClient::StopAndDelete(std::wstring& error)
{
    ScHandle scm;
    scm.handle = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm.handle == nullptr) {
        error = L"OpenSCManager failed: " + util::FormatWin32Error(GetLastError());
        return false;
    }

    ScHandle service;
    service.handle = OpenServiceW(scm.handle, kServiceName,
                                  SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE);
    if (service.handle == nullptr) {
        const DWORD openError = GetLastError();
        if (openError == ERROR_SERVICE_DOES_NOT_EXIST) {
            error.clear();
            return true;
        }
        error = L"OpenService failed: " + util::FormatWin32Error(openError);
        return false;
    }

    SERVICE_STATUS status{};
    if (!ControlService(service.handle, SERVICE_CONTROL_STOP, &status)) {
        const DWORD stopError = GetLastError();
        if (stopError != ERROR_SERVICE_NOT_ACTIVE && stopError != ERROR_SERVICE_CANNOT_ACCEPT_CTRL) {
            error = L"ControlService(STOP) failed: " + util::FormatWin32Error(stopError);
        }
    }

    for (int attempt = 0; attempt < 20; attempt++) {
        SERVICE_STATUS_PROCESS processStatus{};
        DWORD needed = 0;
        if (!QueryServiceStatusEx(service.handle, SC_STATUS_PROCESS_INFO,
                                  reinterpret_cast<LPBYTE>(&processStatus), sizeof(processStatus),
                                  &needed)) {
            break;
        }
        if (processStatus.dwCurrentState == SERVICE_STOPPED) {
            break;
        }
        Sleep(100);
    }

    if (!DeleteService(service.handle)) {
        const DWORD deleteError = GetLastError();
        if (deleteError != ERROR_SERVICE_MARKED_FOR_DELETE) {
            error = L"DeleteService failed: " + util::FormatWin32Error(deleteError);
            return false;
        }
    }

    /*
     * The image is only removable once the service object is gone. A driver
     * still mapped keeps the file locked, so a failure here is expected when
     * the stop did not complete and is not worth surfacing.
     */
    (VOID)DeleteFileW(InstalledDriverPath().c_str());

    error.clear();
    return true;
}

bool DriverClient::IsRunning()
{
    ScHandle scm;
    scm.handle = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm.handle == nullptr) {
        return false;
    }
    ScHandle service;
    service.handle = OpenServiceW(scm.handle, kServiceName, SERVICE_QUERY_STATUS);
    if (service.handle == nullptr) {
        return false;
    }
    SERVICE_STATUS status{};
    return QueryServiceStatus(service.handle, &status) != FALSE &&
           status.dwCurrentState == SERVICE_RUNNING;
}

bool DriverClient::Open(std::wstring& error)
{
    Close();
    device_ = CreateFileW(HWID_USER_PATH, GENERIC_READ | GENERIC_WRITE,
                          FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                          FILE_ATTRIBUTE_NORMAL, nullptr);
    if (device_ == INVALID_HANDLE_VALUE) {
        error = L"Open " HWID_USER_PATH L" failed: " + util::FormatWin32Error(GetLastError());
        return false;
    }
    error.clear();
    return true;
}

void DriverClient::Close()
{
    if (device_ != INVALID_HANDLE_VALUE) {
        CloseHandle(device_);
        device_ = INVALID_HANDLE_VALUE;
    }
}

bool DriverClient::SetConfig(const HWID_CONFIG& config, std::wstring& error)
{
    if (!IsOpen()) {
        error = L"Driver device is not open";
        return false;
    }
    DWORD returned = 0;
    if (!DeviceIoControl(device_, HWID_IOCTL_SET_CONFIG,
                         const_cast<HWID_CONFIG*>(&config), sizeof(config),
                         nullptr, 0, &returned, nullptr)) {
        error = L"SET_CONFIG failed: " + util::FormatWin32Error(GetLastError());
        return false;
    }
    error.clear();
    return true;
}

bool DriverClient::SetSmbiosOrigin(const std::vector<uint8_t>& table, std::wstring& error)
{
    if (!IsOpen()) {
        error = L"Driver device is not open";
        return false;
    }
    if (table.empty()) {
        error = L"No firmware table to send";
        return false;
    }
    DWORD returned = 0;
    if (!DeviceIoControl(device_, HWID_IOCTL_SET_SMBIOS_ORIGIN,
                         const_cast<uint8_t*>(table.data()), static_cast<DWORD>(table.size()),
                         nullptr, 0, &returned, nullptr)) {
        error = L"SET_SMBIOS_ORIGIN failed: " + util::FormatWin32Error(GetLastError());
        return false;
    }
    error.clear();
    return true;
}

bool DriverClient::SetSmbiosTable(const std::vector<uint8_t>& table, std::wstring& error)
{
    if (!IsOpen()) {
        error = L"Driver device is not open";
        return false;
    }
    if (table.empty()) {
        error = L"No firmware table to send";
        return false;
    }
    DWORD returned = 0;
    if (!DeviceIoControl(device_, HWID_IOCTL_SET_SMBIOS_TABLE,
                         const_cast<uint8_t*>(table.data()), static_cast<DWORD>(table.size()),
                         nullptr, 0, &returned, nullptr)) {
        error = L"SET_SMBIOS_TABLE failed: " + util::FormatWin32Error(GetLastError());
        return false;
    }
    error.clear();
    return true;
}

bool DriverClient::GetStatus(HWID_STATUS& status, std::wstring& error)
{
    if (!IsOpen()) {
        error = L"Driver device is not open";
        return false;
    }
    DWORD returned = 0;
    ZeroMemory(&status, sizeof(status));
    if (!DeviceIoControl(device_, HWID_IOCTL_GET_STATUS, nullptr, 0, &status, sizeof(status),
                         &returned, nullptr)) {
        error = L"GET_STATUS failed: " + util::FormatWin32Error(GetLastError());
        return false;
    }
    if (returned < sizeof(status)) {
        error = L"GET_STATUS returned a short buffer";
        return false;
    }
    error.clear();
    return true;
}

bool DriverClient::Clear(std::wstring& error)
{
    if (!IsOpen()) {
        error = L"Driver device is not open";
        return false;
    }
    DWORD returned = 0;
    if (!DeviceIoControl(device_, HWID_IOCTL_CLEAR_CONFIG, nullptr, 0, nullptr, 0, &returned,
                         nullptr)) {
        error = L"CLEAR_CONFIG failed: " + util::FormatWin32Error(GetLastError());
        return false;
    }
    error.clear();
    return true;
}
