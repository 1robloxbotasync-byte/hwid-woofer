#ifndef HWID_IOCTL_H
#define HWID_IOCTL_H

#if defined(_KERNEL_MODE)
#include <ntdef.h>
#else
#include <windows.h>
#endif

/*
 * Shared ABI between hwidspoof.exe and hwid_drv.sys.
 * Both sides are built as x64 by build.ps1; the struct is plain data
 * so the layout is identical in user and kernel mode.
 */

#define HWID_DRIVER_VERSION       0x00010000UL
#define HWID_CONFIG_VERSION       2UL

#define HWID_MAX_DISKS            32
#define HWID_MAX_SERIAL_LEN       64
#define HWID_MAX_TEXT_LEN         96
#define HWID_MAX_VOLUMES          26
#define HWID_MAX_VOLUME_SERIAL_LEN 16
#define HWID_MAX_MEMORY           8

#define HWID_CFG_DISK_SERIAL      0x00000001UL
#define HWID_CFG_VOLUME_SERIAL    0x00000002UL
#define HWID_CFG_SMBIOS           0x00000004UL
/* Keep the configuration in the service key so autostart reloads it. */
#define HWID_CFG_PERSIST          0x00000008UL

/*
 * Names are deliberately boring: they show up in the service list, in
 * \Device, and in loaded-module enumeration. Nothing here needs to advertise
 * what the driver does.
 */
#define HWID_DEVICE_NAME          L"\\Device\\StorHlp"
#define HWID_SYMLINK_NAME         L"\\DosDevices\\StorHlp"
#define HWID_USER_PATH            L"\\\\.\\StorHlp"
#define HWID_SERVICE_NAME         L"StorHlp"
#define HWID_DRIVER_FILE          L"storhlp.sys"

#define HWID_DEVICE_TYPE          FILE_DEVICE_UNKNOWN

#define HWID_IOCTL_SET_CONFIG \
    CTL_CODE(HWID_DEVICE_TYPE, 0x800, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define HWID_IOCTL_GET_STATUS \
    CTL_CODE(HWID_DEVICE_TYPE, 0x801, METHOD_BUFFERED, FILE_READ_DATA)
#define HWID_IOCTL_CLEAR_CONFIG \
    CTL_CODE(HWID_DEVICE_TYPE, 0x802, METHOD_BUFFERED, FILE_WRITE_DATA)
/*
 * Hands the driver the machine's firmware table. The driver also tries to read
 * it from mssmbios at boot, but that read can fail depending on load order, and
 * without the original bytes it cannot rebuild the table after mssmbios
 * republishes it. User mode always has them.
 */
#define HWID_IOCTL_SET_SMBIOS_ORIGIN \
    CTL_CODE(HWID_DEVICE_TYPE, 0x803, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
/*
 * The finished table. User mode builds it with whole strings; the driver
 * cannot, because it rewrites strings in place and has to truncate anything
 * longer than the original. Publishing the finished image keeps the table
 * identical to what the installer produced.
 */
#define HWID_IOCTL_SET_SMBIOS_TABLE \
    CTL_CODE(HWID_DEVICE_TYPE, 0x804, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)

/*
 * DiskSerial[n] applies to physical disk n.
 * VolumeSerial[n] applies to drive letter ('A' + n), as 8 hex characters.
 */
typedef struct _HWID_CONFIG {
    ULONG Size;
    ULONG Version;
    ULONG Flags;
    ULONG Generation;

    CHAR DiskSerial[HWID_MAX_DISKS][HWID_MAX_SERIAL_LEN];
    CHAR VolumeSerial[HWID_MAX_VOLUMES][HWID_MAX_VOLUME_SERIAL_LEN];
    CHAR MemorySerial[HWID_MAX_MEMORY][HWID_MAX_SERIAL_LEN];

    CHAR SystemUuid[40];
    CHAR SystemSerial[HWID_MAX_TEXT_LEN];
    CHAR BaseboardSerial[HWID_MAX_TEXT_LEN];
    CHAR ChassisSerial[HWID_MAX_TEXT_LEN];

    CHAR BiosVendor[HWID_MAX_TEXT_LEN];
    CHAR BiosVersion[HWID_MAX_TEXT_LEN];
    CHAR BiosReleaseDate[16];

    CHAR SystemManufacturer[HWID_MAX_TEXT_LEN];
    CHAR SystemProductName[HWID_MAX_TEXT_LEN];
    CHAR SystemVersion[HWID_MAX_TEXT_LEN];
    CHAR SystemFamily[HWID_MAX_TEXT_LEN];
    CHAR SystemSku[HWID_MAX_TEXT_LEN];

    CHAR BaseboardManufacturer[HWID_MAX_TEXT_LEN];
    CHAR BaseboardProduct[HWID_MAX_TEXT_LEN];
    CHAR BaseboardVersion[HWID_MAX_TEXT_LEN];

    CHAR ChassisManufacturer[HWID_MAX_TEXT_LEN];
    CHAR ChassisVersion[HWID_MAX_TEXT_LEN];

    /*
     * Where each configured volume actually lives on the machine. mountmgr
     * stamps the VPB serial from the NTFS boot sector it reads through the
     * disk stack, so the serial has to be correct in that read. VolumeDisk is
     * 0xFFFFFFFF when the location could not be resolved, and the driver then
     * leaves that volume alone instead of guessing.
     */
    /*
     * What the disk calls itself. A spoofed serial under a real model name is
     * a fingerprint of the spoofer, so model, firmware revision and vendor
     * travel with the serial and are rewritten in the same descriptor.
     */
    CHAR DiskModel[HWID_MAX_DISKS][32];
    CHAR DiskFirmware[HWID_MAX_DISKS][16];
    CHAR DiskVendor[HWID_MAX_DISKS][16];

    ULONG VolumeDisk[HWID_MAX_VOLUMES];
    ULONG VolumePartition[HWID_MAX_VOLUMES];
    ULONGLONG VolumeOffset[HWID_MAX_VOLUMES];
} HWID_CONFIG, *PHWID_CONFIG;

typedef struct _HWID_STATUS {
    ULONG Size;
    ULONG DriverVersion;
    ULONG ConfigVersion;
    ULONG ConfigGeneration;
    ULONG Flags;

    ULONG DiskFilters;
    ULONG PartitionFilters;
    ULONG VolumeFilters;

    ULONG SmbiosActive;
    ULONG SmbiosBytes;
    ULONG SmbiosFieldsPatched;
    ULONG Persisted;

    /* Diagnostics: how many volume-serial queries the filter saw, and what
       happened to them. A count of 0 means the filter never saw the query at
       all, which is a different bug from patching one that was seen. */
    ULONG VolumeQueries;
    ULONG VolumePatched;
    ULONG VolumeDeferred;
    ULONG VolumeSkipped;
    /* Why a seen query was not patched: failed status, buffer too small, or
       the safe-completion queue refused it. */
    ULONG VolumeSkipStatus;
    ULONG VolumeSkipSize;
    ULONG VolumeSkipIrql;
    ULONG DiskQueries;
    ULONG DiskPatched;

    /* Volume filters whose VPB was usable, and how many boot-time reapplies
       have run (the firmware table is republished after the driver loads). */
    ULONG VolumeVpb;
    ULONG SmbiosReapplies;
    ULONG BootRuns;
    ULONG BootSectorsPatched;
    ULONG SmbiosOriginBytes;
    LONG SmbiosBuildStatus;
    /* Result of replacing the physical firmware table, and how many times it
       has been replaced. Non-zero without a patch means the kernel still
       serves the board's real SMBIOS. */
    LONG PhysSmbiosStatus;
    ULONG PhysSmbiosPatched;
    /* What the physical table walk found: entry point offset in the 64K BIOS
       area, the table it names, and the first bytes read from it. */
    /* 1 when the mssmbios filter device is attached and reachable. */
    ULONG SmbiosAttached;
    /* mssmbios filter: requests answered, and how many carried a table. */
    ULONG SmbiosQueries;
    ULONG SmbiosPatched;
    ULONG PhysAnchorOffset;
    ULONG PhysTableLength;
    ULONGLONG PhysTableAddress;
    ULONG PhysFirstBytes;
    /* Last attach result per disk: 0 means attached, anything else is the
       status IoGetDeviceObjectPointer / object creation returned. */
    ULONG DiskAttachStatus[4];
    LONG SmbiosOpenStatus;
    LONG SmbiosWriteStatus;
    /* Attach result per drive letter 2..5 (C, D, E, F). */
    ULONG VolumeAttachStatus[4];
    /* Minifilter registration and how many volumes it mapped to a letter. */
    LONG FltStatus;
    ULONG FltVolumes;
} HWID_STATUS, *PHWID_STATUS;

#endif /* HWID_IOCTL_H */
