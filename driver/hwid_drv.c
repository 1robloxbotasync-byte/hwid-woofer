/*
 * hwid_drv.sys - kernel half of the HWID spoofer.
 *
 * Three jobs, all deliberately small and bounded:
 *   1. Disk filter. Sits above the disk/partition stacks and rewrites the
 *      serial number in STORAGE_DEVICE_DESCRIPTOR, SMART IDENTIFY data and
 *      ATA PASS-THROUGH identify data as it passes back up.
 *   2. Volume filter. Sits above mounted file systems and rewrites
 *      FileFsVolumeInformation.VolumeSerialNumber.
 *   3. SMBIOS. Rewrites the firmware table in
 *      mssmbios\Data\SMBiosData (system UUID, baseboard/chassis/memory
 *      serials, BIOS strings) so every SMBIOS consumer in user mode reads
 *      the spoofed values, and puts the original bytes back on unload.
 *
 * The driver is a demand-start WDM driver loaded by SCM. It has no PnP role
 * and removes every attachment in DriverUnload.
 */

#include <fltKernel.h>
#include <ntstrsafe.h>
#include <ntdddisk.h>
/* ntddstor.h arrives through fltKernel.h; including it again redefines every
   storage interface GUID from the second WDK copy on the include path. */
#include <ntddscsi.h>

#include "../shared/hwid_ioctl.h"

/*
 * Some SDK/WDK builds no longer ship the SMART IOCTL even though storahci
 * still implements it. The value is fixed by the ABI.
 */
#ifndef IOCTL_SMART_RCV_DRIVE_DATA
#define IOCTL_SMART_RCV_DRIVE_DATA \
    CTL_CODE(IOCTL_DISK_BASE, 0x001E, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#endif

#define HWID_TAG 'DwiH'
#define HWID_MAX_PARTITIONS 8
#define HWID_MAX_FILTERS (HWID_MAX_DISKS * (1 + HWID_MAX_PARTITIONS) + HWID_MAX_VOLUMES)
#define HWID_SMBIOS_MAX 0x40000UL

typedef enum _HWID_FILTER_KIND {
    HwidFilterDisk = 0,
    HwidFilterPartition = 1,
    HwidFilterVolume = 2
} HWID_FILTER_KIND;

typedef struct _HWID_FILTER {
    LIST_ENTRY ListEntry;
    PDEVICE_OBJECT Self;
    PDEVICE_OBJECT Lower;
    HWID_FILTER_KIND Kind;
    ULONG DiskNumber;
    ULONG Partition;
    ULONG VolumeIndex;
    /*
     * Volume Parameter Block of the device this filter sits on. A query
     * issued against the file system never reaches a filter below it, so the
     * serial is written where the file system reads it from instead.
     */
    struct _VPB *Vpb;
} HWID_FILTER, *PHWID_FILTER;

typedef enum _HWID_PATCH_TYPE {
    HwidPatchNone = 0,
    HwidPatchKindStorage,
    HwidPatchKindSmart,
    HwidPatchKindAta,
    HwidPatchKindVolume
} HWID_PATCH_TYPE;

typedef struct _HWID_PATCH_CONTEXT {
    HWID_PATCH_TYPE Type;
    ULONG VolumeSerial;
    CHAR Serial[HWID_MAX_SERIAL_LEN];
    CHAR Model[32];
    CHAR Firmware[16];
    CHAR Vendor[16];
} HWID_PATCH_CONTEXT, *PHWID_PATCH_CONTEXT;

/* ------------------------------------------------------------------ */
/* Globals                                                             */
/* ------------------------------------------------------------------ */

static PDRIVER_OBJECT g_DriverObject;
static PDEVICE_OBJECT g_ControlDevice;
static LIST_ENTRY g_Filters;
static KSPIN_LOCK g_FilterLock;

static HWID_CONFIG g_Config;
static KSPIN_LOCK g_ConfigLock;
static ULONG g_ConfigGeneration;

static ERESOURCE g_SmbiosLock;
static BOOLEAN g_SmbiosLockReady;
static PUCHAR g_OriginalSmbios;
static ULONG g_OriginalSmbiosLength;
static PUCHAR g_PatchedSmbios;
static ULONG g_PatchedSmbiosLength;
static ULONG g_SmbiosFieldsPatched;
static BOOLEAN g_SmbiosApplied;

static UNICODE_STRING g_ServiceKeyPath;
static BOOLEAN g_Persisted;

/*
 * What has been attached already. HwidAttachAll runs at boot and again on
 * every SET_CONFIG, and a second attach to the same device would stack a
 * second filter over the first, so each target is attached once.
 */
static BOOLEAN g_DiskAttached[HWID_MAX_DISKS];
static BOOLEAN g_PartAttached[HWID_MAX_DISKS];
static BOOLEAN g_VolumeAttached[HWID_MAX_VOLUMES];

/*
 * Boot-time self-repair. The driver loads before mssmbios publishes
 * SMBiosData, so a rebuild attempted in DriverEntry has nothing to read and
 * the real table wins. A system thread keeps re-attaching to whatever has
 * appeared (USB disks, freshly mounted volumes) and rewrites the table once it
 * exists. A thread is used rather than an I/O timer because the timer never
 * fired on this build, and an unobserved timer is impossible to debug.
 */
static KEVENT g_AutoStop;
static PETHREAD g_AutoThread;

/*
 * Interface notifications. Polling once a second loses the race with mountmgr:
 * the boot sector that carries each volume serial is read when the volume
 * mounts, which can happen between two polls. These fire the moment a disk or
 * volume interface appears, so the filter is in the stack first.
 */
static PVOID g_DiskNotify;
static PVOID g_VolumeNotify;
static const GUID HwidDiskInterface =
    {0x53f56307, 0xb6bf, 0x11d0, {0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b}};
static const GUID HwidVolumeInterface =
    {0x53f5630d, 0xb6bf, 0x11d0, {0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b}};
static ULONG g_DiskAttachStatus[HWID_MAX_DISKS];
static WCHAR g_DiskPrefix[HWID_MAX_DISKS][128];
static ULONG g_VolumeAttachStatus[HWID_MAX_VOLUMES];
static volatile LONG g_BootRuns;
static volatile LONG g_SmbiosReapplies;
static volatile LONG g_BootSectorsPatched;
static volatile LONG g_SmbiosBuildStatus;
/* 0 until the physical firmware table is replaced; the status is published so
   a failed patch is a number to read instead of a mystery. */
static volatile LONG g_PhysSmbiosStatus = STATUS_UNSUCCESSFUL;
static volatile LONG g_PhysSmbiosPatched;
static volatile LONG g_PhysAnchorOffset;
static volatile LONG g_PhysTableLength;
static volatile LONG g_PhysTableAddressLow;
static volatile LONG g_PhysTableAddressHigh;
static volatile LONG g_PhysFirstBytes;
/* The finished table from user mode, published at every boot. */
static PUCHAR g_ServedSmbios;
static ULONG g_ServedSmbiosLength;
static volatile LONG g_SmbiosOpenStatus;
static volatile LONG g_SmbiosWriteStatus;

/* Query counters, reported through HWID_IOCTL_GET_STATUS. */
static volatile LONG g_VolumeQueries;
static volatile LONG g_VolumePatched;
static volatile LONG g_VolumeDeferred;
static volatile LONG g_VolumeSkipped;
static volatile LONG g_VolumeSkipStatus;
static volatile LONG g_VolumeSkipSize;
static volatile LONG g_VolumeSkipIrql;
static volatile LONG g_DiskQueries;
static volatile LONG g_DiskPatched;

static BOOLEAN HwidLockedVolumeSerial(_In_ ULONG VolumeIndex, _Out_ PULONG Serial);
static BOOLEAN HwidSmbiosMatches(VOID);

/*
 * A FileFsVolumeInformation query never reaches a device attached above the
 * file system: user I/O is sent to FileObject->DeviceObject, which is the file
 * system's volume device, not the top of its attached chain (measured: 0
 * volume queries with three volume filters attached). A minifilter is the only
 * supported place to see it.
 */
static PFLT_FILTER g_FltFilter;
static PFLT_VOLUME g_FltVolumes[HWID_MAX_VOLUMES];
static PDEVICE_OBJECT g_SmbiosFilter;
static PDEVICE_OBJECT g_SmbiosLower;
static volatile LONG g_SmbiosQueryCount;
static volatile LONG g_SmbiosPatchCount;
static volatile LONG g_FltStatus;
static volatile LONG g_FltVolumesMapped;

FLT_PREOP_CALLBACK_STATUS HwidPreQueryVolume(_Inout_ PFLT_CALLBACK_DATA Data,
                                             _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                             _Out_ PVOID *CompletionContext);

FLT_POSTOP_CALLBACK_STATUS HwidPostQueryVolume(_Inout_ PFLT_CALLBACK_DATA Data,
                                               _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                               _In_opt_ PVOID CompletionContext,
                                               _In_ FLT_POST_OPERATION_FLAGS Flags);

FLT_POSTOP_CALLBACK_STATUS HwidPostQueryVolumeSafe(_Inout_ PFLT_CALLBACK_DATA Data,
                                                   _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                                   _In_opt_ PVOID CompletionContext,
                                                   _In_ FLT_POST_OPERATION_FLAGS Flags);

FLT_PREOP_CALLBACK_STATUS HwidPreQueryVolume(_Inout_ PFLT_CALLBACK_DATA Data,
                                             _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                             _Out_ PVOID *CompletionContext)
{
    ULONG Serial = 0;

    *CompletionContext = NULL;
    if (Data->Iopb->Parameters.QueryVolumeInformation.FsInformationClass !=
        FileFsVolumeInformation) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    (VOID)InterlockedIncrement(&g_VolumeQueries);

    for (ULONG Index = 0; Index < HWID_MAX_VOLUMES; Index++) {
        if (g_FltVolumes[Index] != NULL && g_FltVolumes[Index] == FltObjects->Volume &&
            HwidLockedVolumeSerial(Index, &Serial) && Serial != 0) {
            *CompletionContext = (PVOID)(ULONG_PTR)Serial;
            return FLT_PREOP_SUCCESS_WITH_CALLBACK;
        }
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

/* VolumeSerialNumber sits at offset 8, so a buffer holding at least up to
   VolumeLabel can be patched; anything shorter is a size probe. */
#define HWID_VOLUME_SERIAL_FLOOR \
    FIELD_OFFSET(FILE_FS_VOLUME_INFORMATION, VolumeLabel)

static void HwidPatchVolumeInfo(_Inout_ PFLT_CALLBACK_DATA Data, ULONG Serial)
{
    PFILE_FS_VOLUME_INFORMATION Info;

    if (Serial == 0) {
        return;
    }
    if (!NT_SUCCESS(Data->IoStatus.Status)) {
        (VOID)InterlockedIncrement(&g_VolumeSkipStatus);
        return;
    }
    if (Data->IoStatus.Information < HWID_VOLUME_SERIAL_FLOOR) {
        if (Data->IoStatus.Information != 0) {
            (VOID)InterlockedIncrement(&g_VolumeSkipSize);
        }
        return;
    }
    Info = (PFILE_FS_VOLUME_INFORMATION)
        Data->Iopb->Parameters.QueryVolumeInformation.VolumeBuffer;
    if (Info == NULL) {
        (VOID)InterlockedIncrement(&g_VolumeSkipped);
        return;
    }
    Info->VolumeSerialNumber = Serial;
    (VOID)InterlockedIncrement(&g_VolumePatched);
}

FLT_POSTOP_CALLBACK_STATUS HwidPostQueryVolume(_Inout_ PFLT_CALLBACK_DATA Data,
                                               _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                               _In_opt_ PVOID CompletionContext,
                                               _In_ FLT_POST_OPERATION_FLAGS Flags)
{
    const ULONG Serial = (ULONG)(ULONG_PTR)CompletionContext;

    if (Serial == 0) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }
    /*
     * A USB volume can complete this query at DISPATCH_LEVEL. Touching the
     * caller's buffer there is not safe, so the patch is queued on a worker
     * and the operation is held until it runs (measured: every D: query
     * skipped, so the USB volume kept its firmware serial).
     */
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        (VOID)InterlockedIncrement(&g_VolumeDeferred);
        if (!FltDoCompletionProcessingWhenSafe(Data, FltObjects, CompletionContext, Flags,
                                               HwidPostQueryVolumeSafe, NULL)) {
            (VOID)InterlockedIncrement(&g_VolumeSkipIrql);
            return FLT_POSTOP_FINISHED_PROCESSING;
        }
        return FLT_POSTOP_MORE_PROCESSING_REQUIRED;
    }

    HwidPatchVolumeInfo(Data, Serial);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

FLT_POSTOP_CALLBACK_STATUS HwidPostQueryVolumeSafe(_Inout_ PFLT_CALLBACK_DATA Data,
                                                   _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                                   _In_opt_ PVOID CompletionContext,
                                                   _In_ FLT_POST_OPERATION_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);

    HwidPatchVolumeInfo(Data, (ULONG)(ULONG_PTR)CompletionContext);
    FltCompletePendedPostOperation(Data);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

/*
 * FltGetVolumeFromName must be called after the filter is registered and the
 * volume is mounted, neither of which holds when disks are attached, so this
 * runs on every repair pass until every attached letter is mapped.
 */
static VOID HwidMapFilterVolumes(VOID)
{
    if (g_FltFilter == NULL) {
        return;
    }

    for (ULONG Letter = 0; Letter < HWID_MAX_VOLUMES; Letter++) {
        WCHAR DriveBuffer[8];
        UNICODE_STRING VolumeName;
        PFILE_OBJECT FileObject = NULL;
        PDEVICE_OBJECT DeviceObject = NULL;
        PFLT_VOLUME FltVolume = NULL;

        if (!g_VolumeAttached[Letter] || g_FltVolumes[Letter] != NULL) {
            continue;
        }

        DriveBuffer[0] = L'\\';
        DriveBuffer[1] = L'?';
        DriveBuffer[2] = L'?';
        DriveBuffer[3] = L'\\';
        DriveBuffer[4] = (WCHAR)(L'A' + Letter);
        DriveBuffer[5] = L':';
        DriveBuffer[6] = L'\0';
        RtlInitUnicodeString(&VolumeName, DriveBuffer);

        if (NT_SUCCESS(FltGetVolumeFromName(g_FltFilter, &VolumeName, &FltVolume))) {
            g_FltVolumes[Letter] = FltVolume;
            (VOID)InterlockedIncrement(&g_FltVolumesMapped);
            continue;
        }

        /* The DOS name can be missing early in boot; the volume device object
           behind the same name is what the filter actually sees. */
        if (!NT_SUCCESS(IoGetDeviceObjectPointer(&VolumeName, FILE_READ_ATTRIBUTES, &FileObject,
                                                 &DeviceObject))) {
            continue;
        }
        if (NT_SUCCESS(FltGetVolumeFromDeviceObject(g_FltFilter, DeviceObject, &FltVolume))) {
            g_FltVolumes[Letter] = FltVolume;
            (VOID)InterlockedIncrement(&g_FltVolumesMapped);
        }
        ObDereferenceObject(FileObject);
    }
}

static const FLT_OPERATION_REGISTRATION HwidFltCallbacks[] = {
    {IRP_MJ_QUERY_VOLUME_INFORMATION, 0, HwidPreQueryVolume, HwidPostQueryVolume},
    {IRP_MJ_OPERATION_END}};

static NTSTATUS HwidFltUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    return STATUS_SUCCESS;
}

static const FLT_REGISTRATION HwidFltRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    HwidFltCallbacks,
    HwidFltUnload,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL};


static NTSTATUS HwidSpoofBootSector(_In_ struct _HWID_FILTER *Filter, _In_ PIRP Irp);
static VOID HwidCaptureOriginalSmbios(VOID);
static NTSTATUS HwidPublishSmbios(_In_ const HWID_CONFIG *Config);
static NTSTATUS HwidPatchPhysicalSmbios(VOID);
static VOID HwidAttachAll(VOID);
static VOID HwidApplyVolumeSerials(VOID);
static BOOLEAN HwidLockedVolumeSerial(_In_ ULONG VolumeIndex, _Out_ PULONG Serial);
static NTSTATUS HwidWriteSmbiosValue(_In_reads_bytes_(Length) PVOID Data, ULONG Length);
static VOID HwidDropPatchedSmbios(_In_ BOOLEAN RestoreOriginal);
static NTSTATUS HwidSavePersistedConfig(VOID);
static VOID HwidDeletePersistedConfig(VOID);
static NTSTATUS HwidWriteHardwareBios(_In_ const HWID_CONFIG *Config);
/* ------------------------------------------------------------------ */
/* Small helpers                                                       */
/* ------------------------------------------------------------------ */

static BOOLEAN HwidStringEmpty(_In_ const CHAR *Value)
{
    return (Value == NULL) || (Value[0] == '\0');
}

static VOID HwidCopyAnsi(_Out_writes_z_(DestLen) CHAR *Dest, SIZE_T DestLen, _In_z_ const CHAR *Source)
{
    if (DestLen == 0) {
        return;
    }
    (VOID)RtlStringCchCopyA(Dest, DestLen, Source);
    Dest[DestLen - 1] = '\0';
}

static INT HwidHexNibble(CHAR Ch)
{
    if (Ch >= '0' && Ch <= '9') {
        return Ch - '0';
    }
    if (Ch >= 'a' && Ch <= 'f') {
        return Ch - 'a' + 10;
    }
    if (Ch >= 'A' && Ch <= 'F') {
        return Ch - 'A' + 10;
    }
    return -1;
}

static BOOLEAN HwidParseVolumeSerial(_In_z_ const CHAR *Text, _Out_ PULONG Serial)
{
    ULONG Value = 0;
    SIZE_T Index;

    if (Text == NULL || Serial == NULL) {
        return FALSE;
    }
    for (Index = 0; Index < 8; Index++) {
        INT Nibble = HwidHexNibble(Text[Index]);
        if (Nibble < 0) {
            return FALSE;
        }
        Value = (Value << 4) | (ULONG)Nibble;
    }
    if (Text[8] != '\0') {
        return FALSE;
    }
    *Serial = Value;
    return TRUE;
}

/* Parse "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" into 16 SMBIOS-order bytes. */
static BOOLEAN HwidParseUuid(_In_z_ const CHAR *Text, _Out_writes_(16) UCHAR *Uuid)
{
    SIZE_T Out = 0;
    SIZE_T Index = 0;

    if (Text == NULL || Uuid == NULL) {
        return FALSE;
    }
    while (Text[Index] != '\0') {
        INT High;
        INT Low;

        if (Text[Index] == '-') {
            Index++;
            continue;
        }
        High = HwidHexNibble(Text[Index]);
        Low = (Text[Index + 1] != '\0') ? HwidHexNibble(Text[Index + 1]) : -1;
        if (High < 0 || Low < 0 || Out >= 16) {
            return FALSE;
        }
        Uuid[Out++] = (UCHAR)((High << 4) | Low);
        Index += 2;
    }
    if (Out != 16) {
        return FALSE;
    }

    /*
     * The text form is big-endian inside each of the first three groups;
     * SMBIOS stores those groups little-endian. Without this swap WMI
     * reports a byte-reversed UUID.
     */
    {
        UCHAR Swap;

        Swap = Uuid[0];
        Uuid[0] = Uuid[3];
        Uuid[3] = Swap;
        Swap = Uuid[1];
        Uuid[1] = Uuid[2];
        Uuid[2] = Swap;
        Swap = Uuid[4];
        Uuid[4] = Uuid[5];
        Uuid[5] = Swap;
        Swap = Uuid[6];
        Uuid[6] = Uuid[7];
        Uuid[7] = Swap;
    }
    return TRUE;
}

static VOID HwidSanitizeAnsi(_Inout_updates_(Len) CHAR *Text, SIZE_T Len)
{
    SIZE_T Index;
    for (Index = 0; Index < Len; Index++) {
        if (Text[Index] == '\0') {
            break;
        }
        if ((UCHAR)Text[Index] < 0x20 || (UCHAR)Text[Index] == 0x7F) {
            Text[Index] = ' ';
        }
    }
    Text[Len - 1] = '\0';
}

/* ------------------------------------------------------------------ */
/* Configuration                                                       */
/* ------------------------------------------------------------------ */

static VOID HwidZeroConfig(VOID)
{
    RtlZeroMemory(&g_Config, sizeof(g_Config));
    g_Config.Size = sizeof(HWID_CONFIG);
    g_Config.Version = HWID_CONFIG_VERSION;
}

static VOID HwidLockedCopyDiskSerial(ULONG Disk, _Out_writes_z_(HWID_MAX_SERIAL_LEN) CHAR *Dest)
{
    KIRQL OldIrql;

    Dest[0] = '\0';
    if (Disk >= HWID_MAX_DISKS) {
        return;
    }
    KeAcquireSpinLock(&g_ConfigLock, &OldIrql);
    HwidCopyAnsi(Dest, HWID_MAX_SERIAL_LEN, g_Config.DiskSerial[Disk]);
    KeReleaseSpinLock(&g_ConfigLock, OldIrql);
}

static VOID HwidLockedCopyDiskIdentity(ULONG Disk, _Out_writes_(32) PCHAR Model,
                                       _Out_writes_(16) PCHAR Firmware,
                                       _Out_writes_(16) PCHAR Vendor)
{
    KIRQL OldIrql;

    Model[0] = '\0';
    Firmware[0] = '\0';
    Vendor[0] = '\0';
    if (Disk >= HWID_MAX_DISKS) {
        return;
    }
    KeAcquireSpinLock(&g_ConfigLock, &OldIrql);
    HwidCopyAnsi(Model, 32, g_Config.DiskModel[Disk]);
    HwidCopyAnsi(Firmware, 16, g_Config.DiskFirmware[Disk]);
    HwidCopyAnsi(Vendor, 16, g_Config.DiskVendor[Disk]);
    KeReleaseSpinLock(&g_ConfigLock, OldIrql);
}

static BOOLEAN HwidLockedVolumeSerial(ULONG VolumeIndex, _Out_ PULONG Serial)
{
    KIRQL OldIrql;
    BOOLEAN Found = FALSE;

    if (VolumeIndex < HWID_MAX_VOLUMES) {
        KeAcquireSpinLock(&g_ConfigLock, &OldIrql);
        if (!HwidStringEmpty(g_Config.VolumeSerial[VolumeIndex])) {
            Found = HwidParseVolumeSerial(g_Config.VolumeSerial[VolumeIndex], Serial);
        }
        KeReleaseSpinLock(&g_ConfigLock, OldIrql);
    }
    return Found;
}

/* ------------------------------------------------------------------ */
/* SMBIOS image                                                        */
/* ------------------------------------------------------------------ */

static NTSTATUS HwidReadRegistryValue(
    _In_z_ PCWSTR KeyPath,
    _In_z_ PCWSTR ValueName,
    _Outptr_ PVOID *Data,
    _Out_ PULONG DataLength,
    _Out_ PULONG ValueType)
{
    UNICODE_STRING KeyName;
    UNICODE_STRING ValueString;
    OBJECT_ATTRIBUTES Attributes;
    HANDLE KeyHandle = NULL;
    NTSTATUS Status;
    PKEY_VALUE_PARTIAL_INFORMATION Info = NULL;
    ULONG InfoSize = FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data) + HWID_SMBIOS_MAX;
    ULONG ResultLength = 0;
    PVOID Buffer = NULL;
    ULONG BufferLength;

    *Data = NULL;
    *DataLength = 0;
    *ValueType = 0;

    RtlInitUnicodeString(&KeyName, KeyPath);
    InitializeObjectAttributes(&Attributes, &KeyName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    Status = ZwOpenKey(&KeyHandle, KEY_READ, &Attributes);
    if (!NT_SUCCESS(Status)) {
        return Status;
    }

    Info = ExAllocatePool2(POOL_FLAG_PAGED, InfoSize, HWID_TAG);
    if (Info == NULL) {
        ZwClose(KeyHandle);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlInitUnicodeString(&ValueString, ValueName);
    Status = ZwQueryValueKey(KeyHandle, &ValueString, KeyValuePartialInformation,
                             Info, InfoSize, &ResultLength);
    if (!NT_SUCCESS(Status) || Info->DataLength == 0 || Info->DataLength > HWID_SMBIOS_MAX) {
        ExFreePoolWithTag(Info, HWID_TAG);
        ZwClose(KeyHandle);
        return NT_SUCCESS(Status) ? STATUS_NOT_FOUND : Status;
    }

    BufferLength = Info->DataLength;
    Buffer = ExAllocatePool2(POOL_FLAG_PAGED, BufferLength, HWID_TAG);
    if (Buffer == NULL) {
        ExFreePoolWithTag(Info, HWID_TAG);
        ZwClose(KeyHandle);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlCopyMemory(Buffer, Info->Data, BufferLength);
    *ValueType = Info->Type;
    *Data = Buffer;
    *DataLength = BufferLength;

    ExFreePoolWithTag(Info, HWID_TAG);
    ZwClose(KeyHandle);
    return STATUS_SUCCESS;
}

/*
 * Replace string index N in a SMBIOS structure's string-set. The string is
 * rewritten in place, space-padded to its original length, so every offset
 * and every other string reference stays valid no matter how long the
 * replacement is. Longer replacements are truncated rather than shifting
 * the table.
 */
static VOID HwidReplaceSmbiosString(
    _Inout_updates_(TableLength) UCHAR *Table,
    ULONG TableLength,
    ULONG StringSetOffset,
    UCHAR Index,
    _In_z_ const CHAR *Replacement,
    _Inout_ PULONG FieldsPatched)
{
    ULONG Offset = StringSetOffset;
    ULONG Current = 1;
    SIZE_T ReplacementLength = 0;

    if (Index == 0 || Replacement == NULL || HwidStringEmpty(Replacement)) {
        return;
    }
    while (Replacement[ReplacementLength] != '\0') {
        ReplacementLength++;
    }

    while (Offset < TableLength && Table[Offset] != '\0') {
        ULONG Length = 0;
        while ((Offset + Length) < TableLength && Table[Offset + Length] != '\0') {
            Length++;
        }
        if (Length == 0 || (Offset + Length) >= TableLength) {
            return;
        }
        if (Current == Index) {
            SIZE_T Copy = ReplacementLength;
            if (Copy > Length) {
                Copy = Length;
            }
            RtlCopyMemory(Table + Offset, Replacement, Copy);
            for (SIZE_T Pad = Copy; Pad < Length; Pad++) {
                Table[Offset + Pad] = ' ';
            }
            (*FieldsPatched)++;
            return;
        }
        Offset += Length + 1;
        Current++;
    }
}

/*
 * Locate the first plausible SMBIOS structure. mssmbios stores the raw table,
 * sometimes behind an 8-byte header. Walking four structures and requiring
 * every string set to terminate rejects the header itself: the header bytes
 * look like a type-0 structure with a huge length, which is exactly what the
 * old single-byte check latched onto.
 */
static ULONG HwidFindSmbiosStart(_In_reads_(Length) const UCHAR *Data, ULONG Length)
{
    ULONG Limit = (Length < 128) ? Length : 128;
    ULONG Offset;

    if (Length < 8) {
        return Length;
    }
    for (Offset = 0; Offset + 4 <= Limit; Offset++) {
        ULONG Cursor = Offset;
        ULONG Step;
        BOOLEAN Valid = TRUE;

        if (Data[Offset] != 0) {
            continue;
        }
        if (Data[Offset + 1] < 0x12 || Data[Offset + 1] > 0x40) {
            continue;
        }
        for (Step = 0; Step < 4; Step++) {
            ULONG StructLength;
            ULONG Next;

            if (Cursor + 4 > Length) {
                Valid = FALSE;
                break;
            }
            StructLength = Data[Cursor + 1];
            if (StructLength < 4 || Cursor + StructLength > Length) {
                Valid = FALSE;
                break;
            }
            Next = Cursor + StructLength;
            while (Next + 1 < Length && !(Data[Next] == 0 && Data[Next + 1] == 0)) {
                Next++;
            }
            if (Next + 1 >= Length) {
                Valid = FALSE;
                break;
            }
            Cursor = Next + 2;
        }
        if (Valid) {
            return Offset;
        }
    }
    return Length;
}

static NTSTATUS HwidBuildSmbiosImage(_In_ const HWID_CONFIG *Config)
{
    PUCHAR Image = NULL;
    ULONG ImageLength;
    ULONG Start;
    ULONG Offset;
    ULONG Fields = 0;
    ULONG MemoryIndex = 0;

    if (g_OriginalSmbios == NULL || g_OriginalSmbiosLength < 16) {
        return STATUS_NOT_FOUND;
    }

    ImageLength = g_OriginalSmbiosLength;
    Image = ExAllocatePool2(POOL_FLAG_PAGED, ImageLength, HWID_TAG);
    if (Image == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlCopyMemory(Image, g_OriginalSmbios, ImageLength);

    Start = HwidFindSmbiosStart(Image, ImageLength);
    if (Start >= ImageLength) {
        ExFreePoolWithTag(Image, HWID_TAG);
        return STATUS_INVALID_IMAGE_FORMAT;
    }

    Offset = Start;
    while (Offset + 4 <= ImageLength) {
        UCHAR Type = Image[Offset];
        UCHAR StructLength = Image[Offset + 1];
        ULONG StringSetOffset;
        ULONG Scan;

        if (StructLength < 4 || (Offset + StructLength) > ImageLength) {
            break;
        }
        StringSetOffset = Offset + StructLength;

        Scan = StringSetOffset;
        while (Scan + 1 < ImageLength && !(Image[Scan] == 0 && Image[Scan + 1] == 0)) {
            Scan++;
        }
        if (Scan + 1 >= ImageLength) {
            break;
        }

        if (Type == 0 && StructLength > 0x08) {
            /* BIOS vendor / version / release date. */
            if (Config->BiosVendor[0]) {
                HwidReplaceSmbiosString(Image, ImageLength, StringSetOffset,
                                        Image[Offset + 0x04], Config->BiosVendor, &Fields);
            }
            if (Config->BiosVersion[0]) {
                HwidReplaceSmbiosString(Image, ImageLength, StringSetOffset,
                                        Image[Offset + 0x05], Config->BiosVersion, &Fields);
            }
            if (Config->BiosReleaseDate[0]) {
                HwidReplaceSmbiosString(Image, ImageLength, StringSetOffset,
                                        Image[Offset + 0x08], Config->BiosReleaseDate, &Fields);
            }
        } else if (Type == 1 && StructLength > 0x08) {
            if (Config->SystemManufacturer[0]) {
                HwidReplaceSmbiosString(Image, ImageLength, StringSetOffset,
                                        Image[Offset + 0x04], Config->SystemManufacturer, &Fields);
            }
            if (Config->SystemProductName[0]) {
                HwidReplaceSmbiosString(Image, ImageLength, StringSetOffset,
                                        Image[Offset + 0x05], Config->SystemProductName, &Fields);
            }
            if (Config->SystemVersion[0]) {
                HwidReplaceSmbiosString(Image, ImageLength, StringSetOffset,
                                        Image[Offset + 0x06], Config->SystemVersion, &Fields);
            }
            if (Config->SystemSerial[0]) {
                HwidReplaceSmbiosString(Image, ImageLength, StringSetOffset,
                                        Image[Offset + 0x07], Config->SystemSerial, &Fields);
            }
            if (Config->SystemUuid[0] && StructLength >= 0x18) {
                UCHAR Uuid[16];
                if (HwidParseUuid(Config->SystemUuid, Uuid)) {
                    RtlCopyMemory(Image + Offset + 0x08, Uuid, sizeof(Uuid));
                    Fields++;
                }
            }
            if (Config->SystemSku[0] && StructLength > 0x19) {
                HwidReplaceSmbiosString(Image, ImageLength, StringSetOffset,
                                        Image[Offset + 0x19], Config->SystemSku, &Fields);
            }
            if (Config->SystemFamily[0] && StructLength > 0x1A) {
                HwidReplaceSmbiosString(Image, ImageLength, StringSetOffset,
                                        Image[Offset + 0x1A], Config->SystemFamily, &Fields);
            }
        } else if (Type == 2 && StructLength > 0x08) {
            if (Config->BaseboardManufacturer[0]) {
                HwidReplaceSmbiosString(Image, ImageLength, StringSetOffset,
                                        Image[Offset + 0x04], Config->BaseboardManufacturer, &Fields);
            }
            if (Config->BaseboardProduct[0]) {
                HwidReplaceSmbiosString(Image, ImageLength, StringSetOffset,
                                        Image[Offset + 0x05], Config->BaseboardProduct, &Fields);
            }
            if (Config->BaseboardVersion[0]) {
                HwidReplaceSmbiosString(Image, ImageLength, StringSetOffset,
                                        Image[Offset + 0x06], Config->BaseboardVersion, &Fields);
            }
            if (Config->BaseboardSerial[0]) {
                HwidReplaceSmbiosString(Image, ImageLength, StringSetOffset,
                                        Image[Offset + 0x07], Config->BaseboardSerial, &Fields);
            }
        } else if (Type == 3 && StructLength > 0x08) {
            if (Config->ChassisManufacturer[0]) {
                HwidReplaceSmbiosString(Image, ImageLength, StringSetOffset,
                                        Image[Offset + 0x04], Config->ChassisManufacturer, &Fields);
            }
            if (Config->ChassisSerial[0]) {
                HwidReplaceSmbiosString(Image, ImageLength, StringSetOffset,
                                        Image[Offset + 0x07], Config->ChassisSerial, &Fields);
            }
            if (Config->ChassisVersion[0]) {
                HwidReplaceSmbiosString(Image, ImageLength, StringSetOffset,
                                        Image[Offset + 0x06], Config->ChassisVersion, &Fields);
            }
        } else if (Type == 17 && StructLength > 0x18) {
            if (MemoryIndex < HWID_MAX_MEMORY && Config->MemorySerial[MemoryIndex][0]) {
                HwidReplaceSmbiosString(Image, ImageLength, StringSetOffset,
                                        Image[Offset + 0x18], Config->MemorySerial[MemoryIndex], &Fields);
                MemoryIndex++;
            }
        } else if (Type == 127) {
            break;
        }

        Offset = Scan + 2;
    }

    /* Publish to the registry first: the value is what consumers read. */
    {
        NTSTATUS WriteStatus = HwidWriteSmbiosValue(Image, ImageLength);
        if (!NT_SUCCESS(WriteStatus)) {
            ExFreePoolWithTag(Image, HWID_TAG);
            return WriteStatus;
        }
    }

    /* Then swap the cached copy used for status reporting. */
    {
        PUCHAR Old;

        ExAcquireResourceExclusiveLite(&g_SmbiosLock, TRUE);
        Old = g_PatchedSmbios;
        g_PatchedSmbios = Image;
        g_PatchedSmbiosLength = ImageLength;
        g_SmbiosFieldsPatched = Fields;
        g_SmbiosApplied = TRUE;
        ExReleaseResourceLite(&g_SmbiosLock);

        if (Old != NULL) {
            ExFreePoolWithTag(Old, HWID_TAG);
        }
    }
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* SMBIOS registry value                                               */
/* ------------------------------------------------------------------ */

/*
 * mssmbios caches the raw firmware table at boot and every SMBIOS consumer
 * in user mode (the WMI MSSmBios provider, Win32_BaseBoard, Win32_BIOS,
 * Win32_PhysicalMemory) reads it back from this one value. Rewriting it is
 * the only way to change what those classes report; a query filter cannot,
 * because the configuration manager fills the caller's buffer after the
 * pre-notification returns.
 *
 * The original bytes are captured in DriverEntry and put back on clear or
 * unload, so the value is never left altered.
 */
static const WCHAR HwidSmbiosKeyPath[] =
    L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\mssmbios\\Data";

static NTSTATUS HwidWriteSmbiosValue(_In_reads_bytes_(Length) PVOID Data, ULONG Length)
{
    UNICODE_STRING KeyName;
    UNICODE_STRING ValueName;
    OBJECT_ATTRIBUTES Attributes;
    HANDLE Key = NULL;
    NTSTATUS Status;

    if (Data == NULL || Length == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    RtlInitUnicodeString(&KeyName, HwidSmbiosKeyPath);
    InitializeObjectAttributes(&Attributes, &KeyName,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    Status = ZwOpenKey(&Key, KEY_ALL_ACCESS, &Attributes);
    g_SmbiosOpenStatus = Status;
    if (!NT_SUCCESS(Status)) {
        return Status;
    }

    RtlInitUnicodeString(&ValueName, L"SMBiosData");
    /* Key, not &Key: the handle is the first parameter, and passing its address
       makes the kernel reject it with STATUS_INVALID_HANDLE. */
    Status = ZwSetValueKey(Key, &ValueName, 0, REG_BINARY, Data, Length);
    g_SmbiosWriteStatus = Status;
    ZwClose(Key);
    return Status;
}

/* ------------------------------------------------------------------ */
/* Persistence                                                         */
/* ------------------------------------------------------------------ */

/* Opens <service>\Parameters. The service key always exists by the time a
 * driver is loaded, so ZwCreateKey only ever creates the subkey. */
static NTSTATUS HwidOpenParameters(_Out_ PHANDLE Key, _In_ ACCESS_MASK Access,
                                   _In_ BOOLEAN Create)
{
    WCHAR Buffer[512];
    UNICODE_STRING Name;
    OBJECT_ATTRIBUTES Attributes;
    ULONG Chars;
    NTSTATUS Status;

    if (!g_ServiceKeyPath.Buffer || g_ServiceKeyPath.Length == 0) {
        return STATUS_UNSUCCESSFUL;
    }
    Chars = g_ServiceKeyPath.Length / sizeof(WCHAR);
    if ((Chars + 11) >= RTL_NUMBER_OF(Buffer)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    RtlCopyMemory(Buffer, g_ServiceKeyPath.Buffer, g_ServiceKeyPath.Length);
    (VOID)RtlStringCchCopyW(Buffer + Chars, RTL_NUMBER_OF(Buffer) - Chars, L"\\Parameters");

    RtlInitUnicodeString(&Name, Buffer);
    InitializeObjectAttributes(&Attributes, &Name, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                               NULL, NULL);

    if (Create) {
        Status = ZwCreateKey(Key, Access, &Attributes, 0, NULL, REG_OPTION_NON_VOLATILE, NULL);
    } else {
        Status = ZwOpenKey(Key, Access, &Attributes);
    }
    return Status;
}

static VOID HwidCopyConfigOut(_Out_ PHWID_CONFIG Dest)
{
    KIRQL OldIrql;

    KeAcquireSpinLock(&g_ConfigLock, &OldIrql);
    RtlCopyMemory(Dest, &g_Config, sizeof(*Dest));
    KeReleaseSpinLock(&g_ConfigLock, OldIrql);
}

static NTSTATUS HwidSavePersistedConfig(VOID)
{
    PHWID_CONFIG Snapshot;
    HANDLE Key = NULL;
    UNICODE_STRING ValueName;
    NTSTATUS Status;

    Snapshot = ExAllocatePool2(POOL_FLAG_PAGED, sizeof(*Snapshot), HWID_TAG);
    if (Snapshot == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    HwidCopyConfigOut(Snapshot);

    Status = HwidOpenParameters(&Key, KEY_SET_VALUE, TRUE);
    if (NT_SUCCESS(Status)) {
        RtlInitUnicodeString(&ValueName, L"Config");
        Status = ZwSetValueKey(Key, &ValueName, 0, REG_BINARY, Snapshot, sizeof(*Snapshot));
        ZwClose(Key);
        g_Persisted = NT_SUCCESS(Status);
    }

    ExFreePoolWithTag(Snapshot, HWID_TAG);
    return Status;
}

static NTSTATUS HwidLoadPersistedConfig(VOID)
{
    HANDLE Key = NULL;
    UNICODE_STRING ValueName;
    PKEY_VALUE_PARTIAL_INFORMATION Info;
    ULONG InfoSize = FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data) + sizeof(HWID_CONFIG);
    ULONG ResultLength = 0;
    KIRQL OldIrql;
    NTSTATUS Status;

    Status = HwidOpenParameters(&Key, KEY_READ, FALSE);
    if (!NT_SUCCESS(Status)) {
        return Status;
    }

    Info = ExAllocatePool2(POOL_FLAG_PAGED, InfoSize, HWID_TAG);
    if (Info == NULL) {
        ZwClose(Key);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    RtlInitUnicodeString(&ValueName, L"Config");
    Status = ZwQueryValueKey(Key, &ValueName, KeyValuePartialInformation, Info, InfoSize,
                             &ResultLength);
    if (NT_SUCCESS(Status) && Info->Type == REG_BINARY &&
        Info->DataLength == sizeof(HWID_CONFIG)) {
        const HWID_CONFIG *Loaded = (const HWID_CONFIG *)Info->Data;
        if (Loaded->Size == sizeof(HWID_CONFIG) && Loaded->Version == HWID_CONFIG_VERSION) {
            KeAcquireSpinLock(&g_ConfigLock, &OldIrql);
            RtlCopyMemory(&g_Config, Loaded, sizeof(HWID_CONFIG));
            g_ConfigGeneration++;
            KeReleaseSpinLock(&g_ConfigLock, OldIrql);
            g_Persisted = TRUE;
        } else {
            Status = STATUS_REVISION_MISMATCH;
        }
    } else {
        Status = STATUS_NOT_FOUND;
    }

    ExFreePoolWithTag(Info, HWID_TAG);
    ZwClose(Key);
    return Status;
}

static VOID HwidDeletePersistedConfig(VOID)
{
    HANDLE Key = NULL;
    UNICODE_STRING ValueName;

    if (NT_SUCCESS(HwidOpenParameters(&Key, KEY_SET_VALUE, FALSE))) {
        RtlInitUnicodeString(&ValueName, L"Config");
        (VOID)ZwDeleteValueKey(Key, &ValueName);
        ZwClose(Key);
    }
    g_Persisted = FALSE;
}

/* ------------------------------------------------------------------ */
/* HARDWARE\DESCRIPTION\System\BIOS                                    */
/* ------------------------------------------------------------------ */

/*
 * The kernel rebuilds this key from SMBIOS at every boot, and a long list of
 * checks read it instead of calling GetSystemFirmwareTable. Writing the same
 * identity here keeps registry readers and IOCTL readers consistent.
 */
static NTSTATUS HwidSetBiosString(_In_ HANDLE Key, _In_z_ PCWSTR Name,
                                  _In_z_ const CHAR *Ansi)
{
    WCHAR Buffer[HWID_MAX_TEXT_LEN];
    UNICODE_STRING ValueName;
    ULONG Index = 0;
    ULONG Bytes;

    if (Ansi == NULL || Ansi[0] == '\0') {
        return STATUS_SUCCESS;
    }
    while (Ansi[Index] != '\0' && Index < (HWID_MAX_TEXT_LEN - 1)) {
        Buffer[Index] = (WCHAR)(UCHAR)Ansi[Index];
        Index++;
    }
    Buffer[Index] = L'\0';
    Bytes = (Index + 1) * sizeof(WCHAR);

    RtlInitUnicodeString(&ValueName, Name);
    return ZwSetValueKey(Key, &ValueName, 0, REG_SZ, Buffer, Bytes);
}

static NTSTATUS HwidWriteHardwareBios(_In_ const HWID_CONFIG *Config)
{
    UNICODE_STRING KeyName;
    OBJECT_ATTRIBUTES Attributes;
    HANDLE Key = NULL;
    NTSTATUS Status;

    RtlInitUnicodeString(&KeyName, L"\\Registry\\Machine\\HARDWARE\\DESCRIPTION\\System\\BIOS");
    InitializeObjectAttributes(&Attributes, &KeyName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                               NULL, NULL);

    Status = ZwOpenKey(&Key, KEY_SET_VALUE, &Attributes);
    if (!NT_SUCCESS(Status)) {
        return Status;
    }

    (VOID)HwidSetBiosString(Key, L"SystemManufacturer", Config->SystemManufacturer);
    (VOID)HwidSetBiosString(Key, L"SystemProductName", Config->SystemProductName);
    (VOID)HwidSetBiosString(Key, L"SystemVersion", Config->SystemVersion);
    (VOID)HwidSetBiosString(Key, L"SystemFamily", Config->SystemFamily);
    (VOID)HwidSetBiosString(Key, L"SystemSKU", Config->SystemSku);
    (VOID)HwidSetBiosString(Key, L"BaseBoardManufacturer", Config->BaseboardManufacturer);
    (VOID)HwidSetBiosString(Key, L"BaseBoardProduct", Config->BaseboardProduct);
    (VOID)HwidSetBiosString(Key, L"BaseBoardVersion", Config->BaseboardVersion);
    (VOID)HwidSetBiosString(Key, L"BIOSVendor", Config->BiosVendor);
    (VOID)HwidSetBiosString(Key, L"BIOSVersion", Config->BiosVersion);
    (VOID)HwidSetBiosString(Key, L"BIOSReleaseDate", Config->BiosReleaseDate);

    /* SystemBiosVersion is REG_MULTI_SZ: version + double NUL. */
    if (!HwidStringEmpty(Config->BiosVersion)) {
        WCHAR Multi[HWID_MAX_TEXT_LEN + 2];
        UNICODE_STRING ValueName;
        ULONG Chars = 0;

        while (Config->BiosVersion[Chars] != '\0' && Chars < (HWID_MAX_TEXT_LEN - 1)) {
            Multi[Chars] = (WCHAR)(UCHAR)Config->BiosVersion[Chars];
            Chars++;
        }
        Multi[Chars] = L'\0';
        Multi[Chars + 1] = L'\0';
        RtlInitUnicodeString(&ValueName, L"SystemBiosVersion");
        (VOID)ZwSetValueKey(Key, &ValueName, 0, REG_MULTI_SZ, Multi,
                            (Chars + 2) * sizeof(WCHAR));
    }

    ZwClose(Key);
    return STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* Filter forwarding                                                   */
/* ------------------------------------------------------------------ */

static NTSTATUS HwidPassThrough(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp)
{
    PHWID_FILTER Filter = (PHWID_FILTER)DeviceObject->DeviceExtension;

    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(Filter->Lower, Irp);
}

static VOID HwidWriteAtaString(_Out_writes_(DestLength) UCHAR *Dest, ULONG DestLength, _In_z_ const CHAR *Source)
{
    SIZE_T Length = 0;

    for (ULONG Index = 0; Index < DestLength; Index++) {
        Dest[Index] = ' ';
    }
    while (Source[Length] != '\0') {
        Length++;
    }
    if (Length > DestLength) {
        Length = DestLength;
    }
    /* ATA IDENTIFY stores each 16-bit word big-endian. */
    for (SIZE_T Index = 0; Index + 1 < Length; Index += 2) {
        Dest[Index] = (UCHAR)Source[Index + 1];
        Dest[Index + 1] = (UCHAR)Source[Index];
    }
}

/*
 * Replaces a descriptor string in place, never growing it: the model, firmware
 * and vendor strings share the same buffer and each one is bounded by the next
 * offset, so writing past the original length would eat its neighbour.
 */
static VOID HwidPatchDescriptorString(_In_ PSTORAGE_DEVICE_DESCRIPTOR Descriptor,
                                      _In_ ULONG BufferLength, _Inout_ PULONG UsedLength,
                                      _Inout_ PULONG OffsetField,
                                      _In_z_ const CHAR *Replacement)
{
    ULONG Space;
    ULONG Original = 0;
    ULONG Wanted = 0;
    PCHAR Target;

    if (*OffsetField == 0 || *OffsetField >= BufferLength || HwidStringEmpty(Replacement)) {
        return;
    }
    Space = BufferLength - *OffsetField;
    Target = (PCHAR)Descriptor + *OffsetField;
    while (Original + 1 < Space && Target[Original] != '\0') {
        Original++;
    }
    if (Original == 0) {
        return;
    }
    while (Replacement[Wanted] != '\0') {
        Wanted++;
    }

    if (Wanted <= Original) {
        RtlCopyMemory(Target, Replacement, Wanted);
        Target[Wanted] = '\0';
        return;
    }

    /*
     * The invented model is longer than the real one, and the strings share
     * one buffer with fixed offsets, so writing over the old value would eat
     * the next field. Park the replacement after everything already returned
     * and repoint the offset at it.
     */
    if (*UsedLength + Wanted + 1 <= BufferLength) {
        PCHAR Tail = (PCHAR)Descriptor + *UsedLength;
        RtlCopyMemory(Tail, Replacement, Wanted + 1);
        *OffsetField = *UsedLength;
        *UsedLength += Wanted + 1;
        return;
    }

    /* No room to grow: shorten rather than corrupt the neighbour. */
    Wanted = Original;
    RtlCopyMemory(Target, Replacement, Wanted);
    Target[Wanted] = '\0';
}

static BOOLEAN HwidPatchStorageDescriptor(_In_ PIRP Irp, _In_ PHWID_PATCH_CONTEXT Context)
{
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG OutputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    PSTORAGE_DEVICE_DESCRIPTOR Descriptor;
    ULONG Offset;
    ULONG Space;

    if (Irp->AssociatedIrp.SystemBuffer == NULL || OutputLength < sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
        return FALSE;
    }
    Descriptor = (PSTORAGE_DEVICE_DESCRIPTOR)Irp->AssociatedIrp.SystemBuffer;
    if ((size_t)Descriptor->Size <
        FIELD_OFFSET(STORAGE_DEVICE_DESCRIPTOR, RawDeviceProperties)) {
        return FALSE;
    }
    Offset = Descriptor->SerialNumberOffset;
    if (Offset == 0 || Offset >= OutputLength) {
        return FALSE;
    }
    Space = OutputLength - Offset;
    if (Space < 2) {
        return FALSE;
    }
    if (HwidStringEmpty(Context->Serial)) {
        return FALSE;
    }
    (VOID)RtlStringCchCopyNA((PCHAR)Descriptor + Offset, Space, Context->Serial, Space - 1);

    {
        ULONG Used = (ULONG)Irp->IoStatus.Information;
        if (Used < sizeof(STORAGE_DEVICE_DESCRIPTOR) || Used > OutputLength) {
            Used = OutputLength;
        }
        HwidPatchDescriptorString(Descriptor, OutputLength, &Used, &Descriptor->ProductIdOffset,
                                  Context->Model);
        HwidPatchDescriptorString(Descriptor, OutputLength, &Used,
                                  &Descriptor->ProductRevisionOffset, Context->Firmware);
        HwidPatchDescriptorString(Descriptor, OutputLength, &Used, &Descriptor->VendorIdOffset,
                                  Context->Vendor);
        Irp->IoStatus.Information = Used;
    }
    return TRUE;
}

static VOID HwidPatchSmartIdentify(_In_ PIRP Irp, _In_ PHWID_PATCH_CONTEXT Context)
{
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG OutputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    ULONG Minimum = FIELD_OFFSET(SENDCMDOUTPARAMS, bBuffer) + 512;
    PSENDCMDOUTPARAMS Output;

    if (Irp->AssociatedIrp.SystemBuffer == NULL || OutputLength < Minimum) {
        return;
    }
    Output = (PSENDCMDOUTPARAMS)Irp->AssociatedIrp.SystemBuffer;
    if (Output->DriverStatus.bDriverError != 0) {
        return;
    }
    HwidWriteAtaString(Output->bBuffer + 20, 20, Context->Serial);
    HwidWriteAtaString(Output->bBuffer + 46, 8, Context->Firmware);
    HwidWriteAtaString(Output->bBuffer + 54, 40, Context->Model);
}

static VOID HwidPatchAtaIdentify(_In_ PIRP Irp, _In_ PHWID_PATCH_CONTEXT Context)
{
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG OutputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    PATA_PASS_THROUGH_EX Ata;
    ULONG Offset;

    if (Irp->AssociatedIrp.SystemBuffer == NULL || OutputLength < sizeof(ATA_PASS_THROUGH_EX)) {
        return;
    }
    Ata = (PATA_PASS_THROUGH_EX)Irp->AssociatedIrp.SystemBuffer;
    if (Ata->DataTransferLength < 512) {
        return;
    }
    Offset = (ULONG)Ata->DataBufferOffset;
    if (Offset < sizeof(ATA_PASS_THROUGH_EX) || Offset > OutputLength ||
        (OutputLength - Offset) < 512) {
        return;
    }
    /* The dispatch path has already verified this is an IDENTIFY command. */
    HwidWriteAtaString((PUCHAR)Irp->AssociatedIrp.SystemBuffer + Offset + 20, 20, Context->Serial);
    HwidWriteAtaString((PUCHAR)Irp->AssociatedIrp.SystemBuffer + Offset + 46, 8,
                       Context->Firmware);
    HwidWriteAtaString((PUCHAR)Irp->AssociatedIrp.SystemBuffer + Offset + 54, 40, Context->Model);
}

/*
 * Writes the serial into a completed volume query. IRP_MJ_QUERY_VOLUME_INFORMATION
 * is METHOD_NEITHER, so the result is in the caller's buffer, never in
 * SystemBuffer, and touching that address is only legal at PASSIVE_LEVEL.
 * Returns FALSE when there is nothing safe to write.
 */
static BOOLEAN HwidWriteVolumeSerial(_In_ PIRP Irp, _In_ ULONG Serial)
{
    PFILE_FS_VOLUME_INFORMATION Info = NULL;

    if (Irp->MdlAddress != NULL) {
        Info = (PFILE_FS_VOLUME_INFORMATION)MmGetSystemAddressForMdlSafe(
            Irp->MdlAddress, NormalPagePriority);
        if (Info == NULL) {
            return FALSE;
        }
    } else if (Irp->UserBuffer != NULL) {
        if (Irp->RequestorMode == UserMode) {
            __try {
                ProbeForWrite(Irp->UserBuffer, sizeof(FILE_FS_VOLUME_INFORMATION), sizeof(ULONG));
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                return FALSE;
            }
        }
        Info = (PFILE_FS_VOLUME_INFORMATION)Irp->UserBuffer;
    } else {
        return FALSE;
    }

    Info->VolumeSerialNumber = Serial;
    return TRUE;
}

typedef struct _HWID_VOLUME_JOB {
    PIRP Irp;
    ULONG Serial;
    PIO_WORKITEM WorkItem;
} HWID_VOLUME_JOB, *PHWID_VOLUME_JOB;

/*
 * A volume query can complete at raised IRQL, where writing the caller's
 * buffer is a bugcheck. The IRP is held instead (completion returns
 * STATUS_MORE_PROCESSING_REQUIRED) and finished from a passive work item.
 */
static IO_WORKITEM_ROUTINE HwidVolumePatchWorker;

static VOID HwidVolumePatchWorker(_In_ PDEVICE_OBJECT DeviceObject, _In_ PVOID Context)
{
    PHWID_VOLUME_JOB Job = (PHWID_VOLUME_JOB)Context;
    PIRP Irp;

    UNREFERENCED_PARAMETER(DeviceObject);

    Irp = Job->Irp;
    if (HwidWriteVolumeSerial(Irp, Job->Serial)) {
        (VOID)InterlockedIncrement(&g_VolumePatched);
    } else {
        (VOID)InterlockedIncrement(&g_VolumeSkipped);
    }

    IoFreeWorkItem(Job->WorkItem);
    ExFreePoolWithTag(Job, HWID_TAG);
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
}

static NTSTATUS HwidPatchCompletion(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp, _In_ PVOID Context)
{
    PHWID_PATCH_CONTEXT Patch = (PHWID_PATCH_CONTEXT)Context;

    UNREFERENCED_PARAMETER(DeviceObject);

    if (Patch->Type == HwidPatchKindVolume) {
        if ((NT_SUCCESS(Irp->IoStatus.Status) ||
             Irp->IoStatus.Status == STATUS_BUFFER_OVERFLOW) &&
            Irp->IoStatus.Information >= sizeof(FILE_FS_VOLUME_INFORMATION)) {
            if (KeGetCurrentIrql() == PASSIVE_LEVEL) {
                if (HwidWriteVolumeSerial(Irp, Patch->VolumeSerial)) {
                    (VOID)InterlockedIncrement(&g_VolumePatched);
                } else {
                    (VOID)InterlockedIncrement(&g_VolumeSkipped);
                }
            } else if (g_ControlDevice != NULL) {
                PHWID_VOLUME_JOB Job =
                    ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*Job), HWID_TAG);
                if (Job != NULL) {
                    Job->WorkItem = IoAllocateWorkItem(g_ControlDevice);
                    if (Job->WorkItem != NULL) {
                        Job->Irp = Irp;
                        Job->Serial = Patch->VolumeSerial;
                        IoQueueWorkItem(Job->WorkItem, HwidVolumePatchWorker, DelayedWorkQueue,
                                        Job);
                        (VOID)InterlockedIncrement(&g_VolumeDeferred);
                        ExFreePoolWithTag(Patch, HWID_TAG);
                        return STATUS_MORE_PROCESSING_REQUIRED;
                    }
                    ExFreePoolWithTag(Job, HWID_TAG);
                }
                (VOID)InterlockedIncrement(&g_VolumeSkipped);
            } else {
                (VOID)InterlockedIncrement(&g_VolumeSkipped);
            }
        } else {
            (VOID)InterlockedIncrement(&g_VolumeSkipped);
        }
    } else {
        switch (Patch->Type) {
        case HwidPatchKindStorage:
            if (HwidPatchStorageDescriptor(Irp, Patch)) {
                (VOID)InterlockedIncrement(&g_DiskPatched);
            }
            break;
        case HwidPatchKindSmart:
            HwidPatchSmartIdentify(Irp, Patch);
            break;
        case HwidPatchKindAta:
            HwidPatchAtaIdentify(Irp, Patch);
            break;
        default:
            break;
        }
    }

    ExFreePoolWithTag(Patch, HWID_TAG);

    if (Irp->PendingReturned) {
        IoMarkIrpPending(Irp);
    }
    return STATUS_SUCCESS;
}

static NTSTATUS HwidForwardWithPatch(_In_ PHWID_FILTER Filter, _In_ PIRP Irp, _In_ PHWID_PATCH_CONTEXT Context)
{
    NTSTATUS Status;

    IoCopyCurrentIrpStackLocationToNext(Irp);
    IoSetCompletionRoutine(Irp, HwidPatchCompletion, Context, TRUE, TRUE, TRUE);
    Status = IoCallDriver(Filter->Lower, Irp);
    /*
     * The completion routine owns Context once the IRP is on the lower
     * stack, including when IoCallDriver returns a failure status, so it
     * must not be freed here.
     */
    return Status;
}

/* ------------------------------------------------------------------ */
/* Spoof entry points                                                  */
/* ------------------------------------------------------------------ */

static NTSTATUS HwidSpoofStorageQuery(_In_ PHWID_FILTER Filter, _In_ PIRP Irp)
{
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    PSTORAGE_PROPERTY_QUERY Query;
    PHWID_PATCH_CONTEXT Context;

    if (Filter->DiskNumber >= HWID_MAX_DISKS) {
        return HwidPassThrough(Filter->Self, Irp);
    }
    (VOID)InterlockedIncrement(&g_DiskQueries);
    if (Stack->Parameters.DeviceIoControl.InputBufferLength < sizeof(STORAGE_PROPERTY_QUERY) ||
        Irp->AssociatedIrp.SystemBuffer == NULL) {
        return HwidPassThrough(Filter->Self, Irp);
    }
    Query = (PSTORAGE_PROPERTY_QUERY)Irp->AssociatedIrp.SystemBuffer;
    if (Query->PropertyId != StorageDeviceProperty) {
        return HwidPassThrough(Filter->Self, Irp);
    }

    Context = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*Context), HWID_TAG);
    if (Context == NULL) {
        return HwidPassThrough(Filter->Self, Irp);
    }
    RtlZeroMemory(Context, sizeof(*Context));
    Context->Type = HwidPatchKindStorage;
    HwidLockedCopyDiskSerial(Filter->DiskNumber, Context->Serial);
    HwidLockedCopyDiskIdentity(Filter->DiskNumber, Context->Model, Context->Firmware,
                               Context->Vendor);
    if (HwidStringEmpty(Context->Serial)) {
        ExFreePoolWithTag(Context, HWID_TAG);
        return HwidPassThrough(Filter->Self, Irp);
    }
    return HwidForwardWithPatch(Filter, Irp, Context);
}

static NTSTATUS HwidSpoofSmart(_In_ PHWID_FILTER Filter, _In_ PIRP Irp)
{
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    PSENDCMDINPARAMS Input;
    PHWID_PATCH_CONTEXT Context;

    if (Filter->DiskNumber >= HWID_MAX_DISKS) {
        return HwidPassThrough(Filter->Self, Irp);
    }
    /*
     * Only IDENTIFY returns a 512-byte ID sector at bBuffer. SMART
     * attribute and threshold reads reuse the same IOCTL and must pass
     * through untouched.
     */
    if (Stack->Parameters.DeviceIoControl.InputBufferLength <
            (ULONG)FIELD_OFFSET(SENDCMDINPARAMS, bBuffer) ||
        Irp->AssociatedIrp.SystemBuffer == NULL) {
        return HwidPassThrough(Filter->Self, Irp);
    }
    Input = (PSENDCMDINPARAMS)Irp->AssociatedIrp.SystemBuffer;
    if (Input->irDriveRegs.bCommandReg != 0xEC && Input->irDriveRegs.bCommandReg != 0xA1) {
        return HwidPassThrough(Filter->Self, Irp);
    }

    Context = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*Context), HWID_TAG);
    if (Context == NULL) {
        return HwidPassThrough(Filter->Self, Irp);
    }
    RtlZeroMemory(Context, sizeof(*Context));
    Context->Type = HwidPatchKindSmart;
    HwidLockedCopyDiskSerial(Filter->DiskNumber, Context->Serial);
    HwidLockedCopyDiskIdentity(Filter->DiskNumber, Context->Model, Context->Firmware,
                               Context->Vendor);
    if (HwidStringEmpty(Context->Serial)) {
        ExFreePoolWithTag(Context, HWID_TAG);
        return HwidPassThrough(Filter->Self, Irp);
    }
    return HwidForwardWithPatch(Filter, Irp, Context);
}

static NTSTATUS HwidSpoofAta(_In_ PHWID_FILTER Filter, _In_ PIRP Irp)
{
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    PATA_PASS_THROUGH_EX Ata;
    PHWID_PATCH_CONTEXT Context;

    if (Filter->DiskNumber >= HWID_MAX_DISKS) {
        return HwidPassThrough(Filter->Self, Irp);
    }
    if (Stack->Parameters.DeviceIoControl.InputBufferLength < sizeof(ATA_PASS_THROUGH_EX) ||
        Irp->AssociatedIrp.SystemBuffer == NULL) {
        return HwidPassThrough(Filter->Self, Irp);
    }
    Ata = (PATA_PASS_THROUGH_EX)Irp->AssociatedIrp.SystemBuffer;
    if (Ata->CurrentTaskFile[6] != 0xEC && Ata->CurrentTaskFile[6] != 0xA1) {
        return HwidPassThrough(Filter->Self, Irp);
    }

    Context = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*Context), HWID_TAG);
    if (Context == NULL) {
        return HwidPassThrough(Filter->Self, Irp);
    }
    RtlZeroMemory(Context, sizeof(*Context));
    Context->Type = HwidPatchKindAta;
    HwidLockedCopyDiskSerial(Filter->DiskNumber, Context->Serial);
    HwidLockedCopyDiskIdentity(Filter->DiskNumber, Context->Model, Context->Firmware,
                               Context->Vendor);
    if (HwidStringEmpty(Context->Serial)) {
        ExFreePoolWithTag(Context, HWID_TAG);
        return HwidPassThrough(Filter->Self, Irp);
    }
    return HwidForwardWithPatch(Filter, Irp, Context);
}

static NTSTATUS HwidSpoofVolumeQuery(_In_ PHWID_FILTER Filter, _In_ PIRP Irp)
{
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    PHWID_PATCH_CONTEXT Context;
    ULONG Serial = 0;

    (VOID)InterlockedIncrement(&g_VolumeQueries);
    if (Stack->Parameters.QueryVolume.FsInformationClass != FileFsVolumeInformation) {
        return HwidPassThrough(Filter->Self, Irp);
    }
    if (Stack->Parameters.QueryVolume.Length < sizeof(FILE_FS_VOLUME_INFORMATION)) {
        return HwidPassThrough(Filter->Self, Irp);
    }
    if (!HwidLockedVolumeSerial(Filter->VolumeIndex, &Serial)) {
        return HwidPassThrough(Filter->Self, Irp);
    }

    Context = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*Context), HWID_TAG);
    if (Context == NULL) {
        return HwidPassThrough(Filter->Self, Irp);
    }
    RtlZeroMemory(Context, sizeof(*Context));
    Context->Type = HwidPatchKindVolume;
    Context->VolumeSerial = Serial;
    return HwidForwardWithPatch(Filter, Irp, Context);
}

static NTSTATUS HwidFilterDispatch(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp)
{
    PHWID_FILTER Filter = (PHWID_FILTER)DeviceObject->DeviceExtension;
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);

    if (Filter == NULL) {
        Irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_DEVICE_REQUEST;
    }

    if (Stack->MajorFunction == IRP_MJ_QUERY_VOLUME_INFORMATION) {
        if (Filter->Kind == HwidFilterVolume) {
            return HwidSpoofVolumeQuery(Filter, Irp);
        }
        return HwidPassThrough(DeviceObject, Irp);
    }

    if (Stack->MajorFunction == IRP_MJ_READ && Filter->Kind != HwidFilterVolume) {
        return HwidSpoofBootSector(Filter, Irp);
    }

    if (Stack->MajorFunction == IRP_MJ_DEVICE_CONTROL ||
        Stack->MajorFunction == IRP_MJ_INTERNAL_DEVICE_CONTROL) {
        ULONG Code = Stack->Parameters.DeviceIoControl.IoControlCode;

        if (Filter->Kind != HwidFilterVolume) {
            switch (Code) {
            case IOCTL_STORAGE_QUERY_PROPERTY:
                return HwidSpoofStorageQuery(Filter, Irp);
            case IOCTL_SMART_RCV_DRIVE_DATA:
                return HwidSpoofSmart(Filter, Irp);
            case IOCTL_ATA_PASS_THROUGH:
                return HwidSpoofAta(Filter, Irp);
            default:
                break;
            }
        }
    }

    return HwidPassThrough(DeviceObject, Irp);
}

/* ------------------------------------------------------------------ */
/* Filter attach                                                       */
/* ------------------------------------------------------------------ */

static NTSTATUS HwidAttachFilter(
    _In_z_ PCWSTR TargetName,
    _In_ HWID_FILTER_KIND Kind,
    _In_ ULONG DiskNumber,
    _In_ ULONG Partition,
    _In_ ULONG VolumeIndex)
{
    UNICODE_STRING Name;
    PFILE_OBJECT FileObject = NULL;
    PDEVICE_OBJECT Target = NULL;
    PDEVICE_OBJECT AttachTarget = NULL;
    PDEVICE_OBJECT FilterDevice = NULL;
    PDEVICE_OBJECT Lower = NULL;
    PHWID_FILTER Entry = NULL;
    NTSTATUS Status;
    KIRQL OldIrql;

    RtlInitUnicodeString(&Name, TargetName);
    Status = IoGetDeviceObjectPointer(&Name, FILE_READ_ATTRIBUTES, &FileObject, &Target);
    if (!NT_SUCCESS(Status)) {
        return Status;
    }

    Status = IoCreateDevice(g_DriverObject,
                            0,
                            NULL,
                            (Kind == HwidFilterVolume) ? FILE_DEVICE_FILE_SYSTEM : FILE_DEVICE_DISK,
                            FILE_DEVICE_SECURE_OPEN,
                            FALSE,
                            &FilterDevice);
    if (!NT_SUCCESS(Status)) {
        ObDereferenceObject(FileObject);
        return Status;
    }

    /*
     * Volumes: a query for FileFsVolumeInformation is answered by the file
     * system, which sits above the volume device, so a filter attached below
     * it never sees the query (measured: 0 volume queries). Attaching above
     * the file system's volume device puts the filter in front of those
     * queries. If nothing is mounted on the volume yet, this pass is skipped
     * and a later one retries.
     */
    AttachTarget = Target;
    if (Kind == HwidFilterVolume) {
        PDEVICE_OBJECT Top = IoGetAttachedDeviceReference(Target);
        if (Top == NULL) {
            ObDereferenceObject(FileObject);
            IoDeleteDevice(FilterDevice);
            return STATUS_NO_SUCH_DEVICE;
        }
        /* Top may already be the file system's volume device, in which case
           Top == Target and attaching to it is still above the file system. */
        AttachTarget = Top;
    }

    Entry = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*Entry), HWID_TAG);
    if (Entry == NULL) {
        if (AttachTarget != Target) {
            ObDereferenceObject(AttachTarget);
        }
        IoDeleteDevice(FilterDevice);
        ObDereferenceObject(FileObject);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(Entry, sizeof(*Entry));
    Entry->Kind = Kind;
    Entry->DiskNumber = DiskNumber;
    Entry->Partition = Partition;
    Entry->VolumeIndex = VolumeIndex;
    Entry->Self = FilterDevice;
    Entry->Vpb = (Kind == HwidFilterVolume) ? Target->Vpb : NULL;
    FilterDevice->DeviceExtension = Entry;

    FilterDevice->Flags |=
        AttachTarget->Flags & (DO_BUFFERED_IO | DO_DIRECT_IO | DO_POWER_PAGABLE);
    FilterDevice->Characteristics = AttachTarget->Characteristics;
    FilterDevice->AlignmentRequirement = AttachTarget->AlignmentRequirement;

    Lower = IoAttachDeviceToDeviceStack(FilterDevice, AttachTarget);
    if (AttachTarget != Target) {
        ObDereferenceObject(AttachTarget);
        AttachTarget = NULL;
    }
    if (Lower == NULL) {
        FilterDevice->DeviceExtension = NULL;
        ExFreePoolWithTag(Entry, HWID_TAG);
        IoDeleteDevice(FilterDevice);
        ObDereferenceObject(FileObject);
        return STATUS_NO_SUCH_DEVICE;
    }
    Entry->Lower = Lower;

    FilterDevice->Flags &= ~DO_DEVICE_INITIALIZING;

    KeAcquireSpinLock(&g_FilterLock, &OldIrql);
    InsertTailList(&g_Filters, &Entry->ListEntry);
    KeReleaseSpinLock(&g_FilterLock, OldIrql);

    ObDereferenceObject(FileObject);
    return STATUS_SUCCESS;
}

/*
 * Attaches to every disk and volume that exists right now. Called once from
 * DriverEntry and again from SET_CONFIG: a USB disk that arrives after boot
 * has nothing to attach to at load time, and without the second pass its
 * serial stays real for the whole session. Already-attached targets are
 * skipped; a second filter stacked on the first would patch the same buffer
 * twice and show up as two filters in the status report.
 */
static VOID HwidAttachAll(VOID)
{
    WCHAR NameBuffer[128];

    for (ULONG Disk = 0; Disk < HWID_MAX_DISKS; Disk++) {
        if (!g_DiskAttached[Disk]) {
            WCHAR DeviceName[128];
            NTSTATUS DiskStatus = STATUS_OBJECT_NAME_NOT_FOUND;

            /*
             * A USB disk is not necessarily \Device\Harddisk<N>\DR<N>: the DR
             * number counts device instances, not disks, so the hard-coded
             * name misses the USB drive with STATUS_OBJECT_NAME_NOT_FOUND. The
             * disk index in the name is right; only the instance suffix is
             * unknown, so try them in order.
             */
            for (ULONG Instance = 0; Instance < 16; Instance++) {
                (VOID)RtlStringCchPrintfW(DeviceName, RTL_NUMBER_OF(DeviceName),
                                          L"\\Device\\Harddisk%lu\\DR%lu", Disk, Instance);
                DiskStatus = HwidAttachFilter(DeviceName, HwidFilterDisk, Disk, 0, 0);
                if (NT_SUCCESS(DiskStatus)) {
                    (VOID)RtlStringCchPrintfW(g_DiskPrefix[Disk],
                                              RTL_NUMBER_OF(g_DiskPrefix[Disk]),
                                              L"\\Device\\Harddisk%lu", Disk);
                    break;
                }
                if (DiskStatus != STATUS_OBJECT_NAME_NOT_FOUND) {
                    break;
                }
            }
            g_DiskAttachStatus[Disk] = (ULONG)DiskStatus;
            if (NT_SUCCESS(DiskStatus)) {
                g_DiskAttached[Disk] = TRUE;
            }
        }
        if (g_DiskAttached[Disk] && !g_PartAttached[Disk]) {
            BOOLEAN any = FALSE;

            for (ULONG Partition = 1; Partition <= HWID_MAX_PARTITIONS; Partition++) {
                (VOID)RtlStringCchPrintfW(NameBuffer, RTL_NUMBER_OF(NameBuffer),
                                          L"%s\\Partition%lu", g_DiskPrefix[Disk], Partition);
                if (NT_SUCCESS(HwidAttachFilter(NameBuffer, HwidFilterPartition, Disk,
                                                 Partition, 0))) {
                    any = TRUE;
                }
            }
            g_PartAttached[Disk] = any;
        }
    }

    for (ULONG Letter = 2; Letter < HWID_MAX_VOLUMES; Letter++) {
        WCHAR DriveBuffer[8];

        DriveBuffer[0] = L'\\';
        DriveBuffer[1] = L'?';
        DriveBuffer[2] = L'?';
        DriveBuffer[3] = L'\\';
        DriveBuffer[4] = (WCHAR)(L'A' + Letter);
        DriveBuffer[5] = L':';
        DriveBuffer[6] = L'\0';

        if (!g_VolumeAttached[Letter]) {
            const NTSTATUS VolumeStatus =
                HwidAttachFilter(DriveBuffer, HwidFilterVolume, 0, 0, Letter);
            g_VolumeAttachStatus[Letter] = (ULONG)VolumeStatus;
            if (!NT_SUCCESS(VolumeStatus)) {
                continue;
            }
            g_VolumeAttached[Letter] = TRUE;

            if (g_FltFilter != NULL && g_FltVolumes[Letter] == NULL) {
                UNICODE_STRING VolumeName;
                PFLT_VOLUME FltVolume = NULL;

                RtlInitUnicodeString(&VolumeName, DriveBuffer);
                if (NT_SUCCESS(
                        FltGetVolumeFromName(g_FltFilter, &VolumeName, &FltVolume))) {
                    g_FltVolumes[Letter] = FltVolume;
                    (VOID)InterlockedIncrement(&g_FltVolumesMapped);
                }
            }
        }
    }
}

/*
 * GetVolumeInformation is answered by the file system above this filter, so a
 * query issued against a file handle never reaches the volume device where
 * the filter sits (measured: 0 volume queries seen, 244 disk queries seen).
 * The value the file system reports is the VPB's serial, so that is what gets
 * written. The pointer is only dereferenced when it carries the type the I/O
 * manager stamps into every VPB; anything else is left alone.
 */
static VOID HwidApplyVolumeSerials(VOID)
{
    ULONG Serials[HWID_MAX_VOLUMES];
    PLIST_ENTRY Node;
    KIRQL OldIrql;

    RtlZeroMemory(Serials, sizeof(Serials));
    for (ULONG Index = 0; Index < HWID_MAX_VOLUMES; Index++) {
        (VOID)HwidLockedVolumeSerial(Index, &Serials[Index]);
    }

    KeAcquireSpinLock(&g_FilterLock, &OldIrql);
    for (Node = g_Filters.Flink; Node != &g_Filters; Node = Node->Flink) {
        PHWID_FILTER Entry = CONTAINING_RECORD(Node, HWID_FILTER, ListEntry);
        if (Entry->Kind != HwidFilterVolume || Entry->Vpb == NULL ||
            Entry->VolumeIndex >= HWID_MAX_VOLUMES) {
            continue;
        }
        if (Entry->Vpb->Type != IO_TYPE_VPB || Serials[Entry->VolumeIndex] == 0) {
            continue;
        }
        Entry->Vpb->SerialNumber = Serials[Entry->VolumeIndex];
    }
    KeReleaseSpinLock(&g_FilterLock, OldIrql);
}

/* Snapshot the firmware table once mssmbios has published it. */
static VOID HwidCaptureOriginalSmbios(VOID)
{
    PVOID Data = NULL;
    ULONG DataLength = 0;
    ULONG ValueType = 0;
    NTSTATUS Status;

    if (g_OriginalSmbios != NULL) {
        return;
    }
    Status = HwidReadRegistryValue(HwidSmbiosKeyPath, L"SMBiosData", &Data, &DataLength,
                                   &ValueType);
    if (!NT_SUCCESS(Status) || ValueType != REG_BINARY || DataLength > HWID_SMBIOS_MAX ||
        Data == NULL) {
        if (Data != NULL) {
            ExFreePoolWithTag(Data, HWID_TAG);
        }
        return;
    }

    if (g_SmbiosLockReady) {
        ExAcquireResourceExclusiveLite(&g_SmbiosLock, TRUE);
    }
    if (g_OriginalSmbios == NULL) {
        g_OriginalSmbios = (PUCHAR)Data;
        g_OriginalSmbiosLength = DataLength;
        Data = NULL;
    }
    if (g_SmbiosLockReady) {
        ExReleaseResourceLite(&g_SmbiosLock);
    }
    if (Data != NULL) {
        ExFreePoolWithTag(Data, HWID_TAG);
    }
}

/*
 * The boot sector read. mountmgr and the file system take the volume serial
 * from the NTFS boot sector (offset 0x48) they read off the disk, and cache it
 * for the life of the mount, so writing the VPB afterwards is too late. The
 * serial is placed in the read itself, matched by disk and byte offset against
 * the location the user mode side resolved for each drive letter.
 */
typedef struct _HWID_BOOT_JOB {
    PUCHAR Buffer;
    ULONG Serial;
} HWID_BOOT_JOB, *PHWID_BOOT_JOB;

static BOOLEAN HwidLockedBootSerial(_In_ ULONG Disk, _In_ ULONG Partition, _In_ LONGLONG Offset,
                                    _Out_ PULONG Serial)
{
    KIRQL OldIrql;
    BOOLEAN Found = FALSE;

    KeAcquireSpinLock(&g_ConfigLock, &OldIrql);
    for (ULONG Index = 0; Index < HWID_MAX_VOLUMES; Index++) {
        if (g_Config.VolumeDisk[Index] == 0xFFFFFFFFUL ||
            g_Config.VolumeDisk[Index] != Disk ||
            HwidStringEmpty(g_Config.VolumeSerial[Index])) {
            continue;
        }
        if (Partition != 0) {
            if (g_Config.VolumePartition[Index] != Partition) {
                continue;
            }
            if (Offset != 0 && (ULONGLONG)Offset != g_Config.VolumeOffset[Index]) {
                continue;
            }
        } else if ((ULONGLONG)Offset != g_Config.VolumeOffset[Index]) {
            continue;
        }
        if (HwidParseVolumeSerial(g_Config.VolumeSerial[Index], Serial)) {
            Found = TRUE;
        }
        break;
    }
    KeReleaseSpinLock(&g_ConfigLock, OldIrql);
    return Found;
}

static NTSTATUS HwidBootSectorCompletion(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp,
                                         _In_ PVOID Context)
{
    PHWID_BOOT_JOB Job = (PHWID_BOOT_JOB)Context;

    UNREFERENCED_PARAMETER(DeviceObject);

    if (NT_SUCCESS(Irp->IoStatus.Status) && Irp->IoStatus.Information >= 0x50 &&
        Job->Buffer != NULL) {
        *(PULONG)(Job->Buffer + 0x48) = Job->Serial;
        (VOID)InterlockedIncrement(&g_BootSectorsPatched);
    }

    ExFreePoolWithTag(Job, HWID_TAG);
    if (Irp->PendingReturned) {
        IoMarkIrpPending(Irp);
    }
    return STATUS_SUCCESS;
}

static NTSTATUS HwidSpoofBootSector(_In_ PHWID_FILTER Filter, _In_ PIRP Irp)
{
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    LONGLONG Offset = Stack->Parameters.Read.ByteOffset.QuadPart;
    ULONG Serial = 0;
    PUCHAR Buffer = NULL;
    PHWID_BOOT_JOB Job;

    if (Stack->Parameters.Read.Length < 512 || (Offset & 0x1FF) != 0) {
        return HwidPassThrough(Filter->Self, Irp);
    }
    if (!HwidLockedBootSerial(Filter->DiskNumber, Filter->Partition, Offset, &Serial)) {
        return HwidPassThrough(Filter->Self, Irp);
    }

    if (Irp->MdlAddress != NULL) {
        Buffer = (PUCHAR)MmGetSystemAddressForMdlSafe(Irp->MdlAddress, NormalPagePriority);
    } else if (Irp->AssociatedIrp.SystemBuffer != NULL) {
        Buffer = (PUCHAR)Irp->AssociatedIrp.SystemBuffer;
    } else if (Irp->UserBuffer != NULL && Irp->RequestorMode == KernelMode) {
        Buffer = (PUCHAR)Irp->UserBuffer;
    }
    if (Buffer == NULL) {
        return HwidPassThrough(Filter->Self, Irp);
    }

    Job = ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(*Job), HWID_TAG);
    if (Job == NULL) {
        return HwidPassThrough(Filter->Self, Irp);
    }
    Job->Buffer = Buffer;
    Job->Serial = Serial;

    IoCopyCurrentIrpStackLocationToNext(Irp);
    IoSetCompletionRoutine(Irp, HwidBootSectorCompletion, Job, TRUE, TRUE, TRUE);
    return IoCallDriver(Filter->Lower, Irp);
}

static NTSTATUS HwidInterfaceNotify(_In_ PVOID NotificationStructure, _In_ PVOID Context)
{
    UNREFERENCED_PARAMETER(NotificationStructure);
    UNREFERENCED_PARAMETER(Context);

    /* A disk or volume just appeared: get into its stack before it mounts. */
    HwidAttachAll();
    HwidApplyVolumeSerials();
    return STATUS_SUCCESS;
}

static VOID HwidRegisterNotifications(VOID)
{
    UNICODE_STRING InterfaceName;

    InterfaceName.Buffer = (PWSTR)&HwidDiskInterface;
    InterfaceName.Length = sizeof(GUID);
    InterfaceName.MaximumLength = sizeof(GUID);
    (VOID)IoRegisterPlugPlayNotification(EventCategoryDeviceInterfaceChange,
                                         PNPNOTIFY_DEVICE_INTERFACE_INCLUDE_EXISTING_INTERFACES,
                                         &InterfaceName, g_DriverObject, HwidInterfaceNotify,
                                         NULL, &g_DiskNotify);

    InterfaceName.Buffer = (PWSTR)&HwidVolumeInterface;
    (VOID)IoRegisterPlugPlayNotification(EventCategoryDeviceInterfaceChange,
                                         PNPNOTIFY_DEVICE_INTERFACE_INCLUDE_EXISTING_INTERFACES,
                                         &InterfaceName, g_DriverObject, HwidInterfaceNotify,
                                         NULL, &g_VolumeNotify);
}

static VOID HwidUnregisterNotifications(VOID)
{
    if (g_DiskNotify != NULL) {
        (VOID)IoUnregisterPlugPlayNotification(g_DiskNotify);
        g_DiskNotify = NULL;
    }
    if (g_VolumeNotify != NULL) {
        (VOID)IoUnregisterPlugPlayNotification(g_VolumeNotify);
        g_VolumeNotify = NULL;
    }
}

static VOID HwidAutoWorker(_In_ PVOID Context)
{
    LARGE_INTEGER Delay;
    ULONG Pass = 0;

    UNREFERENCED_PARAMETER(Context);

    for (;;) {
        const LONG Seconds = (Pass < 20) ? 1 : ((Pass < 60) ? 3 : 30);
        Delay.QuadPart = -((LONGLONG)Seconds * 10000000LL);
        if (KeWaitForSingleObject(&g_AutoStop, Executive, KernelMode, FALSE, &Delay) !=
            STATUS_TIMEOUT) {
            break;
        }

        HwidAttachAll();
        HwidMapFilterVolumes();
        HwidApplyVolumeSerials();

        if (g_OriginalSmbios == NULL) {
            HwidCaptureOriginalSmbios();
        }
        /*
         * Rebuild while the boot is still settling: the table is regenerated
         * by whoever publishes last, so a few passes are needed. Three good
         * rebuilds is enough; after that only the attach passes keep running.
         */
        if (g_OriginalSmbios != NULL && !HwidSmbiosMatches()) {
            PHWID_CONFIG Snapshot =
                ExAllocatePool2(POOL_FLAG_PAGED, sizeof(*Snapshot), HWID_TAG);
            if (Snapshot != NULL) {
                HwidCopyConfigOut(Snapshot);
                if ((Snapshot->Flags & HWID_CFG_SMBIOS) != 0) {
                    g_SmbiosBuildStatus = HwidPublishSmbios(Snapshot);
                    if (NT_SUCCESS(g_SmbiosBuildStatus)) {
                        (VOID)InterlockedIncrement(&g_SmbiosReapplies);
                    }
                    (VOID)HwidWriteHardwareBios(Snapshot);
                }
                ExFreePoolWithTag(Snapshot, HWID_TAG);
            }
        }

        (VOID)InterlockedIncrement(&g_BootRuns);
        Pass++;
    }

    PsTerminateSystemThread(STATUS_SUCCESS);
}

static VOID HwidDetachAll(VOID)
{
    for (;;) {
        PLIST_ENTRY Node;
        PHWID_FILTER Entry;
        KIRQL OldIrql;

        KeAcquireSpinLock(&g_FilterLock, &OldIrql);
        if (IsListEmpty(&g_Filters)) {
            KeReleaseSpinLock(&g_FilterLock, OldIrql);
            break;
        }
        Node = RemoveHeadList(&g_Filters);
        KeReleaseSpinLock(&g_FilterLock, OldIrql);

        Entry = CONTAINING_RECORD(Node, HWID_FILTER, ListEntry);
        if (Entry->Lower != NULL) {
            IoDetachDevice(Entry->Lower);
        }
        if (Entry->Self != NULL) {
            Entry->Self->DeviceExtension = NULL;
            IoDeleteDevice(Entry->Self);
        }
        ExFreePoolWithTag(Entry, HWID_TAG);
    }

    RtlZeroMemory(g_DiskAttached, sizeof(g_DiskAttached));
    RtlZeroMemory(g_PartAttached, sizeof(g_PartAttached));
    RtlZeroMemory(g_VolumeAttached, sizeof(g_VolumeAttached));
}

/* ------------------------------------------------------------------ */
/* Control device                                                      */
/* ------------------------------------------------------------------ */

static NTSTATUS HwidCreateClose(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS HwidGetStatus(_Out_ PHWID_STATUS StatusReport)
{
    PLIST_ENTRY Node;
    KIRQL OldIrql;

    RtlZeroMemory(StatusReport, sizeof(*StatusReport));
    StatusReport->Size = sizeof(HWID_STATUS);
    StatusReport->DriverVersion = HWID_DRIVER_VERSION;

    KeAcquireSpinLock(&g_FilterLock, &OldIrql);
    for (Node = g_Filters.Flink; Node != &g_Filters; Node = Node->Flink) {
        PHWID_FILTER Entry = CONTAINING_RECORD(Node, HWID_FILTER, ListEntry);
        switch (Entry->Kind) {
        case HwidFilterDisk:
            StatusReport->DiskFilters++;
            break;
        case HwidFilterPartition:
            StatusReport->PartitionFilters++;
            break;
        case HwidFilterVolume:
            StatusReport->VolumeFilters++;
            if (Entry->Vpb != NULL && Entry->Vpb->Type == IO_TYPE_VPB) {
                StatusReport->VolumeVpb++;
            }
            break;
        default:
            break;
        }
    }
    KeReleaseSpinLock(&g_FilterLock, OldIrql);

    ExAcquireResourceSharedLite(&g_SmbiosLock, TRUE);
    StatusReport->SmbiosActive = (g_PatchedSmbios != NULL) ? 1 : 0;
    StatusReport->SmbiosBytes = g_PatchedSmbiosLength;
    StatusReport->SmbiosFieldsPatched = g_SmbiosFieldsPatched;
    ExReleaseResourceLite(&g_SmbiosLock);

    StatusReport->Persisted = g_Persisted ? 1 : 0;
    StatusReport->VolumeQueries = (ULONG)g_VolumeQueries;
    StatusReport->VolumePatched = (ULONG)g_VolumePatched;
    StatusReport->VolumeDeferred = (ULONG)g_VolumeDeferred;
    StatusReport->VolumeSkipped = (ULONG)g_VolumeSkipped;
    StatusReport->VolumeSkipStatus = (ULONG)g_VolumeSkipStatus;
    StatusReport->VolumeSkipSize = (ULONG)g_VolumeSkipSize;
    StatusReport->VolumeSkipIrql = (ULONG)g_VolumeSkipIrql;
    StatusReport->DiskQueries = (ULONG)g_DiskQueries;
    StatusReport->DiskPatched = (ULONG)g_DiskPatched;
    StatusReport->SmbiosReapplies = (ULONG)g_SmbiosReapplies;
    StatusReport->BootRuns = (ULONG)g_BootRuns;
    StatusReport->BootSectorsPatched = (ULONG)g_BootSectorsPatched;
    for (ULONG Index = 0; Index < 4; Index++) {
        StatusReport->DiskAttachStatus[Index] = g_DiskAttachStatus[Index];
    }
    StatusReport->SmbiosOriginBytes = g_OriginalSmbiosLength;
    StatusReport->SmbiosBuildStatus = g_SmbiosBuildStatus;
    StatusReport->PhysSmbiosStatus = g_PhysSmbiosStatus;
    StatusReport->PhysSmbiosPatched = (ULONG)g_PhysSmbiosPatched;
    StatusReport->SmbiosAttached = (g_SmbiosFilter != NULL) ? 1UL : 0UL;
    StatusReport->SmbiosQueries = (ULONG)g_SmbiosQueryCount;
    StatusReport->SmbiosPatched = (ULONG)g_SmbiosPatchCount;
    StatusReport->PhysAnchorOffset = (ULONG)g_PhysAnchorOffset;
    StatusReport->PhysTableLength = (ULONG)g_PhysTableLength;
    StatusReport->PhysTableAddress =
        ((ULONGLONG)(ULONG)g_PhysTableAddressHigh << 32) | (ULONG)g_PhysTableAddressLow;
    StatusReport->PhysFirstBytes = (ULONG)g_PhysFirstBytes;
    for (ULONG Index = 0; Index < 4; Index++) {
        StatusReport->VolumeAttachStatus[Index] = g_VolumeAttachStatus[2 + Index];
    }
    StatusReport->FltStatus = g_FltStatus;
    StatusReport->FltVolumes = (ULONG)g_FltVolumesMapped;
    StatusReport->SmbiosOpenStatus = g_SmbiosOpenStatus;
    StatusReport->SmbiosWriteStatus = g_SmbiosWriteStatus;

    KeAcquireSpinLock(&g_ConfigLock, &OldIrql);
    StatusReport->ConfigVersion = g_Config.Version;
    StatusReport->ConfigGeneration = g_ConfigGeneration;
    StatusReport->Flags = g_Config.Flags;
    KeReleaseSpinLock(&g_ConfigLock, OldIrql);

    return STATUS_SUCCESS;
}

/*
 * RestoreOriginal is FALSE when a new image is about to be written: putting
 * the firmware bytes back first would flash the real UUID, and any consumer
 * that read the value between the two writes would cache it.
 */
static VOID HwidDropPatchedSmbios(_In_ BOOLEAN RestoreOriginal)
{
    PUCHAR Old;

    ExAcquireResourceExclusiveLite(&g_SmbiosLock, TRUE);
    if (RestoreOriginal && g_SmbiosApplied && g_OriginalSmbios != NULL) {
        (VOID)HwidWriteSmbiosValue(g_OriginalSmbios, g_OriginalSmbiosLength);
    }
    Old = g_PatchedSmbios;
    g_PatchedSmbios = NULL;
    g_PatchedSmbiosLength = 0;
    g_SmbiosFieldsPatched = 0;
    g_SmbiosApplied = FALSE;
    ExReleaseResourceLite(&g_SmbiosLock);

    if (Old != NULL) {
        ExFreePoolWithTag(Old, HWID_TAG);
    }
}

/*
 * Firmware originals arrive from user mode. The rebuild has to start from the
 * machine's real table, and a driver that cannot read mssmbios (load order) or
 * was applied to an already-spoofed value has no usable copy of it.
 */
static NTSTATUS HwidSetSmbiosOrigin(_In_reads_bytes_(Length) const UCHAR *Table, ULONG Length)
{
    PUCHAR Copy;
    PUCHAR Old;

    if (Table == NULL || Length < 16 || Length > HWID_SMBIOS_MAX) {
        return STATUS_INVALID_PARAMETER;
    }
    Copy = ExAllocatePool2(POOL_FLAG_PAGED, Length, HWID_TAG);
    if (Copy == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlCopyMemory(Copy, Table, Length);

    ExAcquireResourceExclusiveLite(&g_SmbiosLock, TRUE);
    Old = g_OriginalSmbios;
    g_OriginalSmbios = Copy;
    g_OriginalSmbiosLength = Length;
    ExReleaseResourceLite(&g_SmbiosLock);

    if (Old != NULL) {
        ExFreePoolWithTag(Old, HWID_TAG);
    }
    return STATUS_SUCCESS;
}

/*
 * The originals are the real firmware table. Persisting them is what lets the
 * boot-time pattern search work: without them the driver only has its own
 * spoofed table to look for, which of course is not in firmware memory.
 */
static NTSTATUS HwidSaveSmbiosOriginals(VOID)
{
    HANDLE Key = NULL;
    UNICODE_STRING ValueName;
    NTSTATUS Status;

    if (!g_Persisted) {
        return STATUS_SUCCESS;
    }
    Status = HwidOpenParameters(&Key, KEY_SET_VALUE, TRUE);
    if (!NT_SUCCESS(Status)) {
        return Status;
    }
    ExAcquireResourceSharedLite(&g_SmbiosLock, TRUE);
    if (g_OriginalSmbios != NULL && g_OriginalSmbiosLength >= 16) {
        RtlInitUnicodeString(&ValueName, L"Originals");
        Status = ZwSetValueKey(Key, &ValueName, 0, REG_BINARY, g_OriginalSmbios,
                               g_OriginalSmbiosLength);
    }
    ExReleaseResourceLite(&g_SmbiosLock);
    ZwClose(Key);
    return Status;
}

static VOID HwidLoadSmbiosOriginals(VOID)
{
    HANDLE Key = NULL;
    UNICODE_STRING ValueName;
    PKEY_VALUE_PARTIAL_INFORMATION Info;
    ULONG InfoSize = FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data) + HWID_SMBIOS_MAX;
    ULONG ResultLength = 0;
    NTSTATUS Status;

    Status = HwidOpenParameters(&Key, KEY_READ, FALSE);
    if (!NT_SUCCESS(Status)) {
        return;
    }
    Info = ExAllocatePool2(POOL_FLAG_PAGED, InfoSize, HWID_TAG);
    if (Info == NULL) {
        ZwClose(Key);
        return;
    }
    RtlInitUnicodeString(&ValueName, L"Originals");
    Status = ZwQueryValueKey(Key, &ValueName, KeyValuePartialInformation, Info, InfoSize,
                             &ResultLength);
    if (NT_SUCCESS(Status) && Info->Type == REG_BINARY && Info->DataLength >= 64 &&
        Info->DataLength <= HWID_SMBIOS_MAX) {
        PUCHAR Copy = ExAllocatePool2(POOL_FLAG_NON_PAGED, Info->DataLength, HWID_TAG);
        if (Copy != NULL) {
            RtlCopyMemory(Copy, Info->Data, Info->DataLength);
            ExAcquireResourceExclusiveLite(&g_SmbiosLock, TRUE);
            if (g_OriginalSmbios != NULL) {
                ExFreePoolWithTag(g_OriginalSmbios, HWID_TAG);
            }
            g_OriginalSmbios = Copy;
            g_OriginalSmbiosLength = Info->DataLength;
            ExReleaseResourceLite(&g_SmbiosLock);
        }
    }
    ExFreePoolWithTag(Info, HWID_TAG);
    ZwClose(Key);
}

static NTSTATUS HwidSaveServedSmbios(VOID)
{
    HANDLE Key = NULL;
    UNICODE_STRING ValueName;
    NTSTATUS Status;

    if (!g_Persisted) {
        return STATUS_SUCCESS;
    }
    Status = HwidOpenParameters(&Key, KEY_SET_VALUE, TRUE);
    if (!NT_SUCCESS(Status)) {
        return Status;
    }
    ExAcquireResourceSharedLite(&g_SmbiosLock, TRUE);
    if (g_ServedSmbios != NULL && g_ServedSmbiosLength >= 16) {
        RtlInitUnicodeString(&ValueName, L"Table");
        Status = ZwSetValueKey(Key, &ValueName, 0, REG_BINARY, g_ServedSmbios,
                               g_ServedSmbiosLength);
    }
    ExReleaseResourceLite(&g_SmbiosLock);
    ZwClose(Key);
    return Status;
}

static VOID HwidLoadServedSmbios(VOID)
{
    HANDLE Key = NULL;
    UNICODE_STRING ValueName;
    PKEY_VALUE_PARTIAL_INFORMATION Info;
    ULONG InfoSize = FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data) + HWID_SMBIOS_MAX;
    ULONG ResultLength = 0;
    NTSTATUS Status;

    Status = HwidOpenParameters(&Key, KEY_READ, FALSE);
    if (!NT_SUCCESS(Status)) {
        return;
    }
    Info = ExAllocatePool2(POOL_FLAG_PAGED, InfoSize, HWID_TAG);
    if (Info == NULL) {
        ZwClose(Key);
        return;
    }
    RtlInitUnicodeString(&ValueName, L"Table");
    Status = ZwQueryValueKey(Key, &ValueName, KeyValuePartialInformation, Info, InfoSize,
                             &ResultLength);
    if (NT_SUCCESS(Status) && Info->Type == REG_BINARY && Info->DataLength >= 16 &&
        Info->DataLength <= HWID_SMBIOS_MAX) {
        PUCHAR Copy = ExAllocatePool2(POOL_FLAG_NON_PAGED, Info->DataLength, HWID_TAG);
        if (Copy != NULL) {
            RtlCopyMemory(Copy, Info->Data, Info->DataLength);
            ExAcquireResourceExclusiveLite(&g_SmbiosLock, TRUE);
            if (g_ServedSmbios != NULL) {
                ExFreePoolWithTag(g_ServedSmbios, HWID_TAG);
            }
            g_ServedSmbios = Copy;
            g_ServedSmbiosLength = Info->DataLength;
            ExReleaseResourceLite(&g_SmbiosLock);
        }
    }
    ExFreePoolWithTag(Info, HWID_TAG);
    ZwClose(Key);
}

/*
 * The registry copy at mssmbios\Data\SMBiosData is only what this driver
 * wrote. Every consumer that asks the kernel - GetSystemFirmwareTable, WMI,
 * msinfo32 - gets the firmware table Windows copied out of physical memory at
 * boot, so the board, the serials and the memory part numbers stay real until
 * that copy is replaced. This walks the legacy 64K BIOS area for the SMBIOS
 * entry point and overwrites the table in place.
 *
 * Only the served table is written, and only when it fits inside the region
 * the entry point reports: parsers stop at the type 127 terminator, so a
 * shorter table leaves nothing readable behind and the entry point can stay
 * exactly as firmware wrote it.
 */
static NTSTATUS HwidPatchPhysicalSmbios(VOID)
{
    PHYSICAL_ADDRESS Physical;
    PUCHAR LowMemory = NULL;
    PUCHAR Served = NULL;
    PUCHAR Region = NULL;
    ULONG ServedLength = 0;
    ULONG RegionLength = 0;
    ULONGLONG TableAddress = 0;
    ULONGLONG TableLength = 0;
    SIZE_T MappedLength;
    PUCHAR Anchor = NULL;
    NTSTATUS Status = STATUS_NOT_FOUND;

    ExAcquireResourceSharedLite(&g_SmbiosLock, TRUE);
    if (g_ServedSmbios != NULL && g_ServedSmbiosLength >= 32) {
        ServedLength = g_ServedSmbiosLength;
        Served = ExAllocatePool2(POOL_FLAG_NON_PAGED, ServedLength, HWID_TAG);
        if (Served != NULL) {
            RtlCopyMemory(Served, g_ServedSmbios, ServedLength);
        }
    }
    ExReleaseResourceLite(&g_SmbiosLock);
    if (Served == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    /*
     * Uncached: a cached mapping of the BIOS area can hand back stale or zero
     * bytes, which is how the first attempt at this matched garbage and read a
     * 3 MB table out of a 64K region.
     */
    Physical.QuadPart = 0xC0000;
    LowMemory = (PUCHAR)MmMapIoSpace(Physical, 0x40000, MmNonCached);
    if (LowMemory == NULL) {
        ExFreePoolWithTag(Served, HWID_TAG);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    /*
     * Direct match first. The real table is already in hand - user mode
     * captured it and sent it as the originals - so its first bytes are a
     * pattern to find in the BIOS area. No entry point parsing, no address
     * arithmetic, nothing to misread: either the bytes are there or they are
     * not.
     */
    if (g_OriginalSmbios != NULL && g_OriginalSmbiosLength >= 32 &&
        ServedLength >= 32) {
        const ULONG Pattern = 32;
        for (ULONG Offset = 0; Offset + Pattern <= 0x40000; Offset += 16) {
            if (!RtlEqualMemory(LowMemory + Offset, g_OriginalSmbios, Pattern)) {
                continue;
            }
            if (Offset + ServedLength <= 0x40000) {
                RtlCopyMemory(LowMemory + Offset, Served, ServedLength);
                g_PhysAnchorOffset = (LONG)(0xC0000 + Offset);
                g_PhysTableLength = (LONG)ServedLength;
                g_PhysFirstBytes = 0;
                MmUnmapIoSpace(LowMemory, 0x40000);
                ExFreePoolWithTag(Served, HWID_TAG);
                (VOID)InterlockedIncrement(&g_PhysSmbiosPatched);
                return STATUS_SUCCESS;
            }
        }
    }

    /* Fallback: SMBIOS 3.0 entry point first, legacy 2.1 entry point second.
       Both are checksum-verified: a loose match in this area is easy and
       produces a table address pointing at nothing. */
    for (ULONG Offset = 0x30000; Offset + 0x20 <= 0x40000; Offset += 16) {
        if (!RtlEqualMemory(LowMemory + Offset, "_SM3_", 5)) {
            continue;
        }
        PUCHAR Candidate = LowMemory + Offset;
        UCHAR Sum = 0;
        if (Candidate[0x06] != 0x18) {
            continue;
        }
        for (ULONG Index = 0; Index < 0x10; Index++) {
            Sum = (UCHAR)(Sum + Candidate[Index]);
        }
        if (Sum != 0) {
            continue;
        }
        RtlCopyMemory(&TableLength, Candidate + 0x0C, sizeof(ULONG));
        RtlCopyMemory(&TableAddress, Candidate + 0x10, sizeof(ULONGLONG));
        Anchor = Candidate;
        break;
    }
    if (Anchor == NULL) {
        for (ULONG Offset = 0x30000; Offset + 0x20 <= 0x40000; Offset += 16) {
            if (!RtlEqualMemory(LowMemory + Offset, "_SM_", 4)) {
                continue;
            }
            PUCHAR Candidate = LowMemory + Offset;
            const UCHAR AnchorLength = Candidate[0x05];
            UCHAR Sum = 0;
            if (AnchorLength < 0x1F || AnchorLength > 0x40) {
                continue;
            }
            for (ULONG Index = 0; Index < AnchorLength; Index++) {
                Sum = (UCHAR)(Sum + Candidate[Index]);
            }
            if (Sum != 0) {
                continue;
            }
            {
                ULONG LegacyAddress = 0;
                ULONG LegacyLength = 0;
                RtlCopyMemory(&LegacyLength, Candidate + 0x1C, sizeof(ULONG));
                RtlCopyMemory(&LegacyAddress, Candidate + 0x18, sizeof(ULONG));
                TableLength = LegacyLength;
                TableAddress = LegacyAddress;
            }
            Anchor = Candidate;
            break;
        }
    }
    MmUnmapIoSpace(LowMemory, 0x40000);

    g_PhysTableLength = (LONG)TableLength;
    g_PhysTableAddressLow = (LONG)(ULONG)(TableAddress & 0xFFFFFFFFULL);
    g_PhysTableAddressHigh = (LONG)(ULONG)(TableAddress >> 32);

    /*
     * TableLength is the maximum size the entry point advertises, and on this
     * board it is megabytes, not the 64K assumed by the first check - which is
     * why a perfectly good table address was rejected as invalid.
     */
    if (Anchor == NULL || TableAddress == 0 || TableLength < 64 ||
        TableLength > 0x1000000ULL || (TableAddress & 0xF) != 0 || ServedLength > TableLength) {
        ExFreePoolWithTag(Served, HWID_TAG);
        return STATUS_INVALID_PARAMETER;
    }
    /* Anchor is a pointer; record where it sat before the mapping goes away. */
    g_PhysAnchorOffset = (LONG)(ULONG)((ULONG_PTR)Anchor & 0x3FFFF);

    /* Only the head of the region is needed: the served table is smaller than
       the original, so nothing past its own length is written. */
    MappedLength = (SIZE_T)ROUND_TO_PAGES(ServedLength + 0x100);
    Physical.QuadPart = (LONGLONG)TableAddress;
    Region = (PUCHAR)MmMapIoSpace(Physical, MappedLength, MmCached);
    if (Region == NULL) {
        ExFreePoolWithTag(Served, HWID_TAG);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    /* A real table starts with a structure header, never with the terminator. */
    RtlCopyMemory(&g_PhysFirstBytes, Region, sizeof(ULONG));

    /*
     * A re-apply sends the same table again. By then the region already holds
     * it, and the shape guard below reads the served type 1 length and rejects
     * the very bytes it asked for, which is why a healthy machine was
     * reporting STATUS_INVALID_PARAMETER next to a successful patch count.
     */
    if (RtlEqualMemory(Region, Served, ServedLength)) {
        MmUnmapIoSpace(Region, MappedLength);
        ExFreePoolWithTag(Served, HWID_TAG);
        return STATUS_SUCCESS;
    }

    if (Region[0] == 0x7F || Region[1] < 4) {
        MmUnmapIoSpace(Region, MappedLength);
        ExFreePoolWithTag(Served, HWID_TAG);
        return STATUS_INVALID_PARAMETER;
    }

    RtlCopyMemory(Region, Served, ServedLength);
    MmUnmapIoSpace(Region, MappedLength);
    ExFreePoolWithTag(Served, HWID_TAG);

    (VOID)InterlockedIncrement(&g_PhysSmbiosPatched);
    Status = STATUS_SUCCESS;
    return Status;
}

static NTSTATUS HwidSetSmbiosTable(_In_reads_bytes_(Length) const UCHAR *Table, ULONG Length)
{
    PUCHAR Copy;
    PUCHAR Old;

    if (Table == NULL || Length < 16 || Length > HWID_SMBIOS_MAX) {
        return STATUS_INVALID_PARAMETER;
    }
    Copy = ExAllocatePool2(POOL_FLAG_NON_PAGED, Length, HWID_TAG);
    if (Copy == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlCopyMemory(Copy, Table, Length);

    ExAcquireResourceExclusiveLite(&g_SmbiosLock, TRUE);
    Old = g_ServedSmbios;
    g_ServedSmbios = Copy;
    g_ServedSmbiosLength = Length;
    ExReleaseResourceLite(&g_SmbiosLock);

    if (Old != NULL) {
        ExFreePoolWithTag(Old, HWID_TAG);
    }
    (VOID)HwidSaveServedSmbios();
    (VOID)HwidSaveSmbiosOriginals();
    return STATUS_SUCCESS;
}

/* True when the published value already holds what this driver would write. */
static BOOLEAN HwidSmbiosMatches(VOID)
{
    PVOID Data = NULL;
    ULONG DataLength = 0;
    ULONG ValueType = 0;
    BOOLEAN Match = FALSE;

    if (!NT_SUCCESS(HwidReadRegistryValue(HwidSmbiosKeyPath, L"SMBiosData", &Data, &DataLength,
                                          &ValueType))) {
        return FALSE;
    }
    ExAcquireResourceSharedLite(&g_SmbiosLock, TRUE);
    if (g_PatchedSmbios != NULL && DataLength == g_PatchedSmbiosLength &&
        RtlEqualMemory(Data, g_PatchedSmbios, DataLength)) {
        Match = TRUE;
    }
    ExReleaseResourceLite(&g_SmbiosLock);
    if (Data != NULL) {
        ExFreePoolWithTag(Data, HWID_TAG);
    }
    return Match;
}

/*
 * Publish the firmware table: the finished image when user mode supplied one,
 * otherwise a rebuild from the originals.
 */
static NTSTATUS HwidPublishSmbios(_In_ const HWID_CONFIG *Config)
{
    PUCHAR Served = NULL;
    ULONG ServedLength = 0;

    ExAcquireResourceSharedLite(&g_SmbiosLock, TRUE);
    if (g_ServedSmbios != NULL && g_ServedSmbiosLength >= 16) {
        ServedLength = g_ServedSmbiosLength;
        Served = ExAllocatePool2(POOL_FLAG_NON_PAGED, ServedLength, HWID_TAG);
        if (Served != NULL) {
            RtlCopyMemory(Served, g_ServedSmbios, ServedLength);
        }
    }
    ExReleaseResourceLite(&g_SmbiosLock);

    if (Served != NULL) {
        NTSTATUS Status = HwidWriteSmbiosValue(Served, ServedLength);
        if (NT_SUCCESS(Status)) {
            PUCHAR Old;
            ExAcquireResourceExclusiveLite(&g_SmbiosLock, TRUE);
            Old = g_PatchedSmbios;
            g_PatchedSmbios = Served;
            g_PatchedSmbiosLength = ServedLength;
            g_SmbiosApplied = TRUE;
            ExReleaseResourceLite(&g_SmbiosLock);
            if (Old != NULL) {
                ExFreePoolWithTag(Old, HWID_TAG);
            }
            /* The registry copy is not what anything reads: replace the
               firmware table in memory too, so kernel consumers see it. */
            g_PhysSmbiosStatus = HwidPatchPhysicalSmbios();
            return STATUS_SUCCESS;
        }
        ExFreePoolWithTag(Served, HWID_TAG);
        return Status;
    }

    return HwidBuildSmbiosImage(Config);
}

static NTSTATUS HwidSetConfig(_In_reads_bytes_(InputLength) const HWID_CONFIG *NewConfig, ULONG InputLength)
{
    PHWID_CONFIG Local;
    KIRQL OldIrql;
    SIZE_T Index;

    if (InputLength < sizeof(HWID_CONFIG) || NewConfig == NULL) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if (NewConfig->Size != sizeof(HWID_CONFIG) || NewConfig->Version != HWID_CONFIG_VERSION) {
        return STATUS_REVISION_MISMATCH;
    }

    /*
     * HWID_CONFIG is roughly 5 KB. Keeping it off the 12 KB kernel stack
     * leaves room for the SMBIOS parser and registry work below.
     */
    Local = ExAllocatePool2(POOL_FLAG_PAGED, sizeof(*Local), HWID_TAG);
    if (Local == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlCopyMemory(Local, NewConfig, sizeof(*Local));

    HwidSanitizeAnsi(Local->SystemUuid, sizeof(Local->SystemUuid));
    HwidSanitizeAnsi(Local->SystemSerial, sizeof(Local->SystemSerial));
    HwidSanitizeAnsi(Local->BaseboardSerial, sizeof(Local->BaseboardSerial));
    HwidSanitizeAnsi(Local->ChassisSerial, sizeof(Local->ChassisSerial));
    HwidSanitizeAnsi(Local->BiosVendor, sizeof(Local->BiosVendor));
    HwidSanitizeAnsi(Local->BiosVersion, sizeof(Local->BiosVersion));
    HwidSanitizeAnsi(Local->BiosReleaseDate, sizeof(Local->BiosReleaseDate));
    HwidSanitizeAnsi(Local->SystemManufacturer, sizeof(Local->SystemManufacturer));
    HwidSanitizeAnsi(Local->SystemProductName, sizeof(Local->SystemProductName));
    HwidSanitizeAnsi(Local->SystemVersion, sizeof(Local->SystemVersion));
    HwidSanitizeAnsi(Local->SystemFamily, sizeof(Local->SystemFamily));
    HwidSanitizeAnsi(Local->SystemSku, sizeof(Local->SystemSku));
    HwidSanitizeAnsi(Local->BaseboardManufacturer, sizeof(Local->BaseboardManufacturer));
    HwidSanitizeAnsi(Local->BaseboardProduct, sizeof(Local->BaseboardProduct));
    HwidSanitizeAnsi(Local->BaseboardVersion, sizeof(Local->BaseboardVersion));
    HwidSanitizeAnsi(Local->ChassisManufacturer, sizeof(Local->ChassisManufacturer));
    HwidSanitizeAnsi(Local->ChassisVersion, sizeof(Local->ChassisVersion));

    for (Index = 0; Index < HWID_MAX_DISKS; Index++) {
        HwidSanitizeAnsi(Local->DiskSerial[Index], HWID_MAX_SERIAL_LEN);
    }
    for (Index = 0; Index < HWID_MAX_VOLUMES; Index++) {
        HwidSanitizeAnsi(Local->VolumeSerial[Index], HWID_MAX_VOLUME_SERIAL_LEN);
    }
    for (Index = 0; Index < HWID_MAX_MEMORY; Index++) {
        HwidSanitizeAnsi(Local->MemorySerial[Index], HWID_MAX_SERIAL_LEN);
    }

    Local->Size = sizeof(HWID_CONFIG);
    Local->Version = HWID_CONFIG_VERSION;

    KeAcquireSpinLock(&g_ConfigLock, &OldIrql);
    RtlCopyMemory(&g_Config, Local, sizeof(g_Config));
    g_ConfigGeneration++;
    KeReleaseSpinLock(&g_ConfigLock, OldIrql);

    /*
     * Only skip the restore when a replacement image is about to be written;
     * a config without the SMBIOS flag must put the firmware bytes back.
     */
    {
        const BOOLEAN applySmbios = (Local->Flags & HWID_CFG_SMBIOS) != 0;
        HwidDropPatchedSmbios(applySmbios ? FALSE : TRUE);
        if (applySmbios) {
            g_SmbiosBuildStatus = HwidPublishSmbios(Local);
            (VOID)HwidWriteHardwareBios(Local);
        }
    }
    if ((Local->Flags & HWID_CFG_PERSIST) != 0) {
        (VOID)HwidSavePersistedConfig();
        /* g_Persisted is only set by that save, so the table follows it. */
        (VOID)HwidSaveServedSmbios();
        (VOID)HwidSaveSmbiosOriginals();
    } else {
        /* A non-perma apply cancels any earlier stored identity. */
        HwidDeletePersistedConfig();
    }

    ExFreePoolWithTag(Local, HWID_TAG);

    /* Pick up anything that appeared since the last pass (removable disks,
       volumes mounted after boot). This runs at PASSIVE in IOCTL context. */
    HwidAttachAll();
    HwidApplyVolumeSerials();

    return STATUS_SUCCESS;
}

static NTSTATUS HwidDeviceControl(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp)
{
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG Code = Stack->Parameters.DeviceIoControl.IoControlCode;
    ULONG InputLength = Stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG OutputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID Buffer = Irp->AssociatedIrp.SystemBuffer;
    NTSTATUS Status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG Information = 0;

    UNREFERENCED_PARAMETER(DeviceObject);

    switch (Code) {
    case HWID_IOCTL_SET_CONFIG:
        Status = HwidSetConfig((const HWID_CONFIG *)Buffer, InputLength);
        break;

    case HWID_IOCTL_SET_SMBIOS_ORIGIN:
        Status = HwidSetSmbiosOrigin((const UCHAR *)Buffer, InputLength);
        break;

    case HWID_IOCTL_SET_SMBIOS_TABLE:
        Status = HwidSetSmbiosTable((const UCHAR *)Buffer, InputLength);
        break;

    case HWID_IOCTL_GET_STATUS:
        if (Buffer == NULL || OutputLength < sizeof(HWID_STATUS)) {
            Status = STATUS_BUFFER_TOO_SMALL;
        } else {
            Status = HwidGetStatus((PHWID_STATUS)Buffer);
            Information = sizeof(HWID_STATUS);
        }
        break;

    case HWID_IOCTL_CLEAR_CONFIG: {
        KIRQL OldIrql;

        KeAcquireSpinLock(&g_ConfigLock, &OldIrql);
        HwidZeroConfig();
        g_ConfigGeneration++;
        KeReleaseSpinLock(&g_ConfigLock, OldIrql);
        HwidDropPatchedSmbios(TRUE);
        HwidDeletePersistedConfig();
        Status = STATUS_SUCCESS;
        break;
    }

    default:
        break;
    }

    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = Information;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Status;
}

static NTSTATUS HwidControlDispatch(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp)
{
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);

    switch (Stack->MajorFunction) {
    case IRP_MJ_CREATE:
    case IRP_MJ_CLOSE:
        return HwidCreateClose(DeviceObject, Irp);
    case IRP_MJ_DEVICE_CONTROL:
        return HwidDeviceControl(DeviceObject, Irp);
    default:
        Irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_DEVICE_REQUEST;
    }
}

/*
 * Filter devices and the control device share one driver object, so every
 * entry point routes by device. Without this split a storage IRP would land
 * on the IOCTL handler and a control IOCTL could be forwarded down a disk.
 */
/*
 * GetSystemFirmwareTable does not read firmware memory: it asks mssmbios,
 * which copied the table into pool at boot. Replacing the physical table
 * afterwards changes nothing for any reader, so the request is answered
 * instead. The IOCTL number is undocumented and build-specific, so the check
 * is on the payload: an SMBIOS table, with or without the 8-byte
 * RawSMBIOSData header that GetSystemFirmwareTable puts in front of it.
 */
static NTSTATUS HwidSmbiosComplete(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp,
                                   _In_opt_ PVOID Context)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    UNREFERENCED_PARAMETER(Context);

    if (NT_SUCCESS(Irp->IoStatus.Status) && Irp->AssociatedIrp.SystemBuffer != NULL) {
        PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
        const ULONG OutputLength = Stack->Parameters.DeviceIoControl.OutputBufferLength;
        PUCHAR Buffer = (PUCHAR)Irp->AssociatedIrp.SystemBuffer;
        ULONG Offset = 0;

        if (OutputLength >= 16 && Buffer[0] == 0x00 && Buffer[1] >= 0x12 && Buffer[1] <= 0x40) {
            Offset = 0;
        } else if (OutputLength >= 24 && Buffer[8] == 0x00 && Buffer[9] >= 0x12 &&
                   Buffer[9] <= 0x40) {
            Offset = 8;
        } else {
            return STATUS_SUCCESS;
        }

        (VOID)InterlockedIncrement(&g_SmbiosQueryCount);
        ExAcquireResourceSharedLite(&g_SmbiosLock, TRUE);
        if (g_ServedSmbios != NULL && g_ServedSmbiosLength >= 32 &&
            Offset + g_ServedSmbiosLength <= OutputLength) {
            RtlCopyMemory(Buffer + Offset, g_ServedSmbios, g_ServedSmbiosLength);
            if (Offset >= 8) {
                /* RawSMBIOSData carries the table length at offset 4. */
                RtlCopyMemory(Buffer + 4, &g_ServedSmbiosLength, sizeof(ULONG));
            }
            Irp->IoStatus.Information = Offset + g_ServedSmbiosLength;
            (VOID)InterlockedIncrement(&g_SmbiosPatchCount);
        }
        ExReleaseResourceLite(&g_SmbiosLock);
    }

    if (Irp->PendingReturned) {
        IoMarkIrpPending(Irp);
    }
    return STATUS_SUCCESS;
}

static NTSTATUS HwidSmbiosDispatch(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    if (g_SmbiosLower == NULL) {
        Irp->IoStatus.Status = STATUS_DEVICE_NOT_READY;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_DEVICE_NOT_READY;
    }
    IoCopyCurrentIrpStackLocationToNext(Irp);
    IoSetCompletionRoutine(Irp, HwidSmbiosComplete, NULL, TRUE, TRUE, TRUE);
    return IoCallDriver(g_SmbiosLower, Irp);
}

static NTSTATUS HwidDispatch(_In_ PDEVICE_OBJECT DeviceObject, _In_ PIRP Irp)
{
    if (DeviceObject == g_ControlDevice) {
        return HwidControlDispatch(DeviceObject, Irp);
    }
    if (DeviceObject == g_SmbiosFilter) {
        return HwidSmbiosDispatch(DeviceObject, Irp);
    }
    return HwidFilterDispatch(DeviceObject, Irp);
}

/* ------------------------------------------------------------------ */
/* Driver lifetime                                                     */
/* ------------------------------------------------------------------ */

static VOID HwidDriverUnload(_In_ PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING SymbolicLink;

    UNREFERENCED_PARAMETER(DriverObject);

    if (g_SmbiosFilter != NULL) {
        if (g_SmbiosLower != NULL) {
            IoDetachDevice(g_SmbiosLower);
            g_SmbiosLower = NULL;
        }
        IoDeleteDevice(g_SmbiosFilter);
        g_SmbiosFilter = NULL;
    }

    if (g_FltFilter != NULL) {
        FltUnregisterFilter(g_FltFilter);
        g_FltFilter = NULL;
    }
    for (ULONG Index = 0; Index < HWID_MAX_VOLUMES; Index++) {
        if (g_FltVolumes[Index] != NULL) {
            FltObjectDereference(g_FltVolumes[Index]);
            g_FltVolumes[Index] = NULL;
        }
    }

    HwidUnregisterNotifications();

    /* Stop the self-repair thread before anything it touches goes away. */
    KeSetEvent(&g_AutoStop, IO_NO_INCREMENT, FALSE);
    if (g_AutoThread != NULL) {
        (VOID)KeWaitForSingleObject(g_AutoThread, Executive, KernelMode, FALSE, NULL);
        ObDereferenceObject(g_AutoThread);
        g_AutoThread = NULL;
    }

    HwidDetachAll();

    /* Put the firmware table back before the snapshot is freed. */
    HwidDropPatchedSmbios(TRUE);

    RtlInitUnicodeString(&SymbolicLink, HWID_SYMLINK_NAME);
    (VOID)IoDeleteSymbolicLink(&SymbolicLink);

    if (g_ControlDevice != NULL) {
        IoDeleteDevice(g_ControlDevice);
        g_ControlDevice = NULL;
    }

    ExAcquireResourceExclusiveLite(&g_SmbiosLock, TRUE);
    if (g_OriginalSmbios != NULL) {
        ExFreePoolWithTag(g_OriginalSmbios, HWID_TAG);
        g_OriginalSmbios = NULL;
    }
    ExReleaseResourceLite(&g_SmbiosLock);

    if (g_ServiceKeyPath.Buffer != NULL) {
        ExFreePoolWithTag(g_ServiceKeyPath.Buffer, HWID_TAG);
        g_ServiceKeyPath.Buffer = NULL;
        g_ServiceKeyPath.Length = 0;
        g_ServiceKeyPath.MaximumLength = 0;
    }

    if (g_SmbiosLockReady) {
        ExDeleteResourceLite(&g_SmbiosLock);
        g_SmbiosLockReady = FALSE;
    }
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    UNICODE_STRING DeviceName;
    UNICODE_STRING SymbolicLink;
    NTSTATUS Status;

    g_DriverObject = DriverObject;
    InitializeListHead(&g_Filters);
    KeInitializeSpinLock(&g_FilterLock);
    KeInitializeSpinLock(&g_ConfigLock);
    ExInitializeResourceLite(&g_SmbiosLock);
    g_SmbiosLockReady = TRUE;
    HwidZeroConfig();

    /* Keep our own copy of \Registry\Machine\...\Services\HwidSpoofer. */
    if (RegistryPath != NULL && RegistryPath->Buffer != NULL && RegistryPath->Length != 0) {
        g_ServiceKeyPath.Buffer = ExAllocatePool2(POOL_FLAG_PAGED,
                                                  RegistryPath->Length + sizeof(WCHAR), HWID_TAG);
        if (g_ServiceKeyPath.Buffer != NULL) {
            RtlCopyMemory(g_ServiceKeyPath.Buffer, RegistryPath->Buffer, RegistryPath->Length);
            g_ServiceKeyPath.Length = RegistryPath->Length;
            g_ServiceKeyPath.MaximumLength = RegistryPath->Length + sizeof(WCHAR);
            g_ServiceKeyPath.Buffer[RegistryPath->Length / sizeof(WCHAR)] = L'\0';
        }
    }

    for (ULONG Index = 0; Index <= IRP_MJ_MAXIMUM_FUNCTION; Index++) {
        DriverObject->MajorFunction[Index] = HwidDispatch;
    }
    DriverObject->DriverUnload = HwidDriverUnload;

    RtlInitUnicodeString(&DeviceName, HWID_DEVICE_NAME);
    Status = IoCreateDevice(DriverObject,
                            0,
                            &DeviceName,
                            FILE_DEVICE_UNKNOWN,
                            FILE_DEVICE_SECURE_OPEN,
                            FALSE,
                            &g_ControlDevice);
    if (!NT_SUCCESS(Status)) {
        return Status;
    }
    g_ControlDevice->Flags |= DO_BUFFERED_IO;

    RtlInitUnicodeString(&SymbolicLink, HWID_SYMLINK_NAME);
    Status = IoCreateSymbolicLink(&SymbolicLink, &DeviceName);
    if (!NT_SUCCESS(Status)) {
        IoDeleteDevice(g_ControlDevice);
        g_ControlDevice = NULL;
        return Status;
    }

    /*
     * Layer on mssmbios as well: the physical-table patch only matters if it
     * lands before mssmbios copies firmware, and this one works regardless of
     * load order because it answers the request itself.
     */
    {
        UNICODE_STRING SmbiosName;
        PFILE_OBJECT SmbiosFile = NULL;
        PDEVICE_OBJECT SmbiosTarget = NULL;
        PDEVICE_OBJECT SmbiosDevice = NULL;
        NTSTATUS SmbiosStatus;

        RtlInitUnicodeString(&SmbiosName, L"\\Device\\Mssmbios");
        SmbiosStatus = IoGetDeviceObjectPointer(&SmbiosName, FILE_READ_ATTRIBUTES, &SmbiosFile,
                                                &SmbiosTarget);
        if (NT_SUCCESS(SmbiosStatus)) {
            SmbiosStatus = IoCreateDevice(DriverObject, 0, NULL, FILE_DEVICE_UNKNOWN,
                                          FILE_DEVICE_SECURE_OPEN, FALSE, &SmbiosDevice);
            if (NT_SUCCESS(SmbiosStatus)) {
                SmbiosDevice->Flags |=
                    SmbiosTarget->Flags & (DO_BUFFERED_IO | DO_DIRECT_IO | DO_POWER_PAGABLE);
                g_SmbiosLower = IoAttachDeviceToDeviceStack(SmbiosDevice, SmbiosTarget);
                if (g_SmbiosLower != NULL) {
                    SmbiosDevice->Flags &= ~DO_DEVICE_INITIALIZING;
                    g_SmbiosFilter = SmbiosDevice;
                } else {
                    IoDeleteDevice(SmbiosDevice);
                }
            }
            ObDereferenceObject(SmbiosFile);
        }
    }

    /*
     * Snapshot the firmware table. Every rebuild copies this, so the value
     * on disk can always be put back byte for byte.
     */
    HwidCaptureOriginalSmbios();

    /*
     * Perma mode: the service is AUTO_START, so the configuration written by
     * --install is reloaded here on every boot. The SMBIOS value is rewritten
     * each time because mssmbios regenerates it from firmware during boot.
     */
    {
        PHWID_CONFIG Boot = ExAllocatePool2(POOL_FLAG_PAGED, sizeof(*Boot), HWID_TAG);
        if (Boot != NULL) {
            if (NT_SUCCESS(HwidLoadPersistedConfig())) {
                HwidLoadServedSmbios();
                HwidLoadSmbiosOriginals();
                HwidCopyConfigOut(Boot);
                if ((Boot->Flags & HWID_CFG_SMBIOS) != 0) {
                    /*
                     * Publish the served table, not a rebuild: a rebuild has to
                     * fit every string into its original slot and cuts memory
                     * serials to eight characters.
                     */
                    g_SmbiosBuildStatus = HwidPublishSmbios(Boot);
                    (VOID)HwidWriteHardwareBios(Boot);
                }
            }
            ExFreePoolWithTag(Boot, HWID_TAG);
        }
    }

    HwidAttachAll();
    HwidApplyVolumeSerials();

    /*
     * Start the self-repair thread last: it is what makes the identity survive
     * the boot, because both mssmbios and USB enumeration happen after this
     * entry point runs. Failing to start it leaves the driver fully usable for
     * the session, so the error is not fatal.
     */
    HwidRegisterNotifications();

    /*
     * The volume info path: user I/O targets the file system's own volume
     * device, so only a minifilter sees FileFsVolumeInformation queries.
     */
    {
        PFLT_FILTER Filter = NULL;
        NTSTATUS FltStatus = FltRegisterFilter(DriverObject, &HwidFltRegistration, &Filter);
        g_FltStatus = FltStatus;
        if (NT_SUCCESS(FltStatus)) {
            g_FltFilter = Filter;
            (VOID)FltStartFiltering(Filter);
            HwidMapFilterVolumes();
        }
    }

    KeInitializeEvent(&g_AutoStop, NotificationEvent, FALSE);
    {
        HANDLE ThreadHandle = NULL;
        Status = PsCreateSystemThread(&ThreadHandle, THREAD_ALL_ACCESS, NULL, NULL, NULL,
                                      HwidAutoWorker, NULL);
        if (NT_SUCCESS(Status)) {
            (VOID)ObReferenceObjectByHandle(ThreadHandle, THREAD_ALL_ACCESS, NULL, KernelMode,
                                            (PVOID *)&g_AutoThread, NULL);
            ZwClose(ThreadHandle);
        }
    }

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
               "HWID: driver loaded, smbios=%lu bytes\n", g_OriginalSmbiosLength);

    return STATUS_SUCCESS;
}
