#pragma once

#include <windows.h>

#include "../shared/hwid_ioctl.h"

#include <string>
#include <vector>

class DriverClient {
public:
    DriverClient() = default;
    ~DriverClient();

    DriverClient(const DriverClient&) = delete;
    DriverClient& operator=(const DriverClient&) = delete;

    static bool InstallAndStart(const std::wstring& driverPath, DWORD startType,
                                std::wstring& error);
    /*
     * Writes the service, the image and the stored configuration without
     * starting anything. Used when the boot policy will accept the image
     * only after the next reboot (test signing enabled but not yet in
     * effect): at boot the AUTO_START driver loads the same config and
     * applies it before anyone logs in.
     */
    static bool StageForNextBoot(const std::wstring& driverPath, const HWID_CONFIG& config,
                                 std::wstring& error);
    static bool StopAndDelete(std::wstring& error);
    static bool IsRunning();

    bool Open(std::wstring& error);
    void Close();
    bool IsOpen() const { return device_ != INVALID_HANDLE_VALUE; }

    bool SetConfig(const HWID_CONFIG& config, std::wstring& error);
    /* The firmware table the driver rebuilds from. Must arrive before SetConfig
       or the driver has nothing to rebuild on a boot where mssmbios published
       after it loaded. */
    bool SetSmbiosOrigin(const std::vector<uint8_t>& table, std::wstring& error);
    /* The finished table. The driver republishes these exact bytes at boot, so
       the firmware surface matches what the installer wrote. */
    bool SetSmbiosTable(const std::vector<uint8_t>& table, std::wstring& error);
    bool GetStatus(HWID_STATUS& status, std::wstring& error);
    bool Clear(std::wstring& error);

private:
    HANDLE device_ = INVALID_HANDLE_VALUE;
};
