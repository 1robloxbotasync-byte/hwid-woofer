// RobRunDriver - process memory mapper + read/write + remote thread.
// METHOD_BUFFERED IOCTLs, single mapped view of one target process, no writes
// to the game's image. Unload-safe: every handle and view is released.
#include <ntddk.h>
#include <wdm.h>

#define DEVICE_NAME L"\\Device\\RobRunDriver"
#define SYMLINK_NAME L"\\DosDevices\\RobRunDriver"

#define IOCTL_MAP_PROCESS   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_READ_MEM      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_WRITE_MEM     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_UNMAP         CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_ALLOC_MEM     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_CREATE_THREAD CTL_CODE(FILE_DEVICE_UNKNOWN, 0x806, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_QUERY_BASE    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x807, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define MAX_IO 0x1000

typedef struct { ULONG Pid; ULONG64 ImageBase; ULONG Success; } MAP_REQ;
typedef struct { ULONG64 Address; ULONG Size; ULONG Success; UCHAR Data[MAX_IO]; } MEM_REQ;
typedef struct { ULONG Size; ULONG64 Address; ULONG Success; } ALLOC_REQ;
typedef struct { ULONG64 Address; ULONG64 Parameter; ULONG64 ThreadHandle; ULONG Success; } THREAD_REQ;

static PVOID  g_MapBase    = NULL;
static SIZE_T g_ViewSize   = 0;
static ULONG  g_MappedPid  = 0;
static HANDLE g_ProcHandle = NULL;
static PDEVICE_OBJECT g_Device = NULL;

// Declared here because ntddk.h leaves these in ntifs.h.
NTSTATUS NTAPI RtlCreateUserThread(
    HANDLE ProcessHandle, PSECURITY_DESCRIPTOR SecurityDescriptor, BOOLEAN CreateSuspended,
    ULONG StackZeroBits, SIZE_T StackReserve, SIZE_T StackCommit,
    PVOID StartAddress, PVOID StartParameter, PHANDLE ThreadHandle, PCLIENT_ID ClientId);

NTSTATUS NTAPI ZwAllocateVirtualMemory(
    HANDLE ProcessHandle, PVOID* BaseAddress, ULONG_PTR ZeroBits,
    PSIZE_T RegionSize, ULONG AllocationType, ULONG Protect);

static VOID UnmapAll(VOID) {
    if (g_MapBase && g_ProcHandle) ZwUnmapViewOfSection(g_ProcHandle, g_MapBase);
    if (g_ProcHandle) ZwClose(g_ProcHandle);
    g_MapBase = NULL;
    g_ViewSize = 0;
    g_MappedPid = 0;
    g_ProcHandle = NULL;
}

static NTSTATUS MapProcess(ULONG pid, PULONG64 imageBase) {
    UnmapAll();

    OBJECT_ATTRIBUTES oa;
    CLIENT_ID cid;
    InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    cid.UniqueProcess = (HANDLE)(ULONG_PTR)pid;
    cid.UniqueThread = NULL;

    HANDLE h = NULL;
    NTSTATUS st = ZwOpenProcess(&h, PROCESS_ALL_ACCESS, &oa, &cid);
    if (!NT_SUCCESS(st)) return st;

    PVOID base = NULL;
    SIZE_T size = 0;
    st = ZwMapViewOfSection(h, h, &base, 0, 0, NULL, &size, ViewUnmap, 0, PAGE_READWRITE);
    if (!NT_SUCCESS(st)) { ZwClose(h); return st; }

    g_MapBase = base;
    g_ViewSize = size;
    g_MappedPid = pid;
    g_ProcHandle = h;
    *imageBase = (ULONG64)base;
    return STATUS_SUCCESS;
}

static NTSTATUS DispatchCreate(PDEVICE_OBJECT dev, PIRP irp) {
    UNREFERENCED_PARAMETER(dev);
    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS DispatchClose(PDEVICE_OBJECT dev, PIRP irp) {
    UNREFERENCED_PARAMETER(dev);
    UnmapAll();
    irp->IoStatus.Status = STATUS_SUCCESS;
    irp->IoStatus.Information = 0;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS DispatchIoCtl(PDEVICE_OBJECT dev, PIRP irp) {
    UNREFERENCED_PARAMETER(dev);

    PIO_STACK_LOCATION sl = IoGetCurrentIrpStackLocation(irp);
    PVOID  buf  = irp->AssociatedIrp.SystemBuffer;
    ULONG  inL  = sl->Parameters.DeviceIoControl.InputBufferLength;
    ULONG  outL = sl->Parameters.DeviceIoControl.OutputBufferLength;
    ULONG  code = sl->Parameters.DeviceIoControl.IoControlCode;

    irp->IoStatus.Information = 0;
    NTSTATUS st = STATUS_INVALID_PARAMETER;

    if (!buf) {
        irp->IoStatus.Status = STATUS_INVALID_PARAMETER;
        IoCompleteRequest(irp, IO_NO_INCREMENT);
        return STATUS_INVALID_PARAMETER;
    }

    switch (code) {
    case IOCTL_MAP_PROCESS: {
        if (inL < sizeof(MAP_REQ) || outL < sizeof(MAP_REQ)) break;
        MAP_REQ* r = (MAP_REQ*)buf;
        ULONG64 base = 0;
        st = MapProcess(r->Pid, &base);
        r->ImageBase = base;
        r->Success = NT_SUCCESS(st) ? 1 : 0;
        irp->IoStatus.Information = sizeof(MAP_REQ);
        break;
    }
    case IOCTL_QUERY_BASE: {
        if (outL < sizeof(MAP_REQ)) break;
        MAP_REQ* r = (MAP_REQ*)buf;
        r->ImageBase = (ULONG64)g_MapBase;
        r->Success = g_MapBase ? 1 : 0;
        irp->IoStatus.Information = sizeof(MAP_REQ);
        st = STATUS_SUCCESS;
        break;
    }
    case IOCTL_READ_MEM: {
        if (inL < sizeof(MEM_REQ) || outL < sizeof(MEM_REQ)) break;
        MEM_REQ* r = (MEM_REQ*)buf;
        if (!g_MapBase) { st = STATUS_INVALID_DEVICE_STATE; break; }
        ULONG bytes = r->Size > MAX_IO ? MAX_IO : r->Size;
        // Fail closed on an out-of-range request instead of faulting the box.
        if (r->Address >= g_ViewSize || bytes > g_ViewSize - (SIZE_T)r->Address) {
            r->Success = 0;
            r->Size = 0;
            irp->IoStatus.Information = sizeof(MEM_REQ);
            st = STATUS_SUCCESS;
            break;
        }
        RtlCopyMemory(r->Data, (UCHAR*)g_MapBase + r->Address, bytes);
        r->Size = bytes;
        r->Success = 1;
        irp->IoStatus.Information = sizeof(MEM_REQ);
        st = STATUS_SUCCESS;
        break;
    }
    case IOCTL_WRITE_MEM: {
        if (inL < sizeof(MEM_REQ) || outL < sizeof(MEM_REQ)) break;
        MEM_REQ* r = (MEM_REQ*)buf;
        if (!g_MapBase) { st = STATUS_INVALID_DEVICE_STATE; break; }
        ULONG bytes = r->Size > MAX_IO ? MAX_IO : r->Size;
        if (r->Address >= g_ViewSize || bytes > g_ViewSize - (SIZE_T)r->Address) {
            r->Success = 0;
            irp->IoStatus.Information = sizeof(MEM_REQ);
            st = STATUS_SUCCESS;
            break;
        }
        RtlCopyMemory((UCHAR*)g_MapBase + r->Address, r->Data, bytes);
        r->Size = bytes;
        r->Success = 1;
        irp->IoStatus.Information = sizeof(MEM_REQ);
        st = STATUS_SUCCESS;
        break;
    }
    case IOCTL_UNMAP: {
        UnmapAll();
        st = STATUS_SUCCESS;
        break;
    }
    case IOCTL_ALLOC_MEM: {
        if (inL < sizeof(ALLOC_REQ) || outL < sizeof(ALLOC_REQ)) break;
        ALLOC_REQ* r = (ALLOC_REQ*)buf;
        if (!g_ProcHandle) { st = STATUS_INVALID_DEVICE_STATE; break; }
        PVOID base = NULL;
        SIZE_T size = r->Size;
        st = ZwAllocateVirtualMemory(g_ProcHandle, &base, 0, &size,
                                     MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        r->Address = (ULONG64)base;
        r->Success = NT_SUCCESS(st) ? 1 : 0;
        irp->IoStatus.Information = sizeof(ALLOC_REQ);
        break;
    }
    case IOCTL_CREATE_THREAD: {
        if (inL < sizeof(THREAD_REQ) || outL < sizeof(THREAD_REQ)) break;
        THREAD_REQ* r = (THREAD_REQ*)buf;
        if (!g_ProcHandle) { st = STATUS_INVALID_DEVICE_STATE; break; }
        HANDLE th = NULL;
        st = RtlCreateUserThread(g_ProcHandle, NULL, FALSE, 0, 0, 0,
                                 (PVOID)(ULONG_PTR)r->Address,
                                 (PVOID)(ULONG_PTR)r->Parameter, &th, NULL);
        if (NT_SUCCESS(st) && th) ZwClose(th);
        r->ThreadHandle = (ULONG64)(ULONG_PTR)th;
        r->Success = NT_SUCCESS(st) ? 1 : 0;
        irp->IoStatus.Information = sizeof(THREAD_REQ);
        break;
    }
    default:
        break;
    }

    irp->IoStatus.Status = st;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return st;
}

static VOID DriverUnload(PDRIVER_OBJECT o) {
    UNREFERENCED_PARAMETER(o);
    UnmapAll();
    UNICODE_STRING link;
    RtlInitUnicodeString(&link, SYMLINK_NAME);
    IoDeleteSymbolicLink(&link);
    if (g_Device) { IoDeleteDevice(g_Device); g_Device = NULL; }
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    UNREFERENCED_PARAMETER(RegistryPath);

    UNICODE_STRING devName;
    RtlInitUnicodeString(&devName, DEVICE_NAME);

    NTSTATUS st = IoCreateDevice(DriverObject, 0, &devName,
                                 FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN,
                                 FALSE, &g_Device);
    if (!NT_SUCCESS(st)) return st;

    UNICODE_STRING link;
    RtlInitUnicodeString(&link, SYMLINK_NAME);
    st = IoCreateSymbolicLink(&link, &devName);
    if (!NT_SUCCESS(st)) { IoDeleteDevice(g_Device); g_Device = NULL; return st; }

    DriverObject->DriverUnload = DriverUnload;
    DriverObject->MajorFunction[IRP_MJ_CREATE] = DispatchCreate;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = DispatchClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchIoCtl;

    g_Device->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}
