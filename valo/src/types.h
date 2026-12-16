#pragma once

#include <ntddk.h>
#include "log.h"
#include <ntimage.h>
#include <ntdddisk.h>
#include <ntddscsi.h>
#include <ntddstor.h>
#include <storduid.h>
#include <ata.h>
#include <ntstrsafe.h>

extern "C" {
    NTKERNELAPI NTSTATUS ObReferenceObjectByName(
        PUNICODE_STRING ObjectName,
        ULONG Attributes,
        PACCESS_STATE AccessState,
        ACCESS_MASK DesiredAccess,
        POBJECT_TYPE ObjectType,
        KPROCESSOR_MODE AccessMode,
        PVOID ParseContext,
        PVOID* Object);

    NTKERNELAPI POBJECT_TYPE* IoDriverObjectType;

    NTKERNELAPI NTSTATUS ZwQuerySystemInformation(
        ULONG SystemInformationClass,
        PVOID SystemInformation,
        ULONG SystemInformationLength,
        PULONG ReturnLength);

    NTKERNELAPI PVOID MmMapIoSpaceEx(
        PHYSICAL_ADDRESS PhysicalAddress,
        SIZE_T NumberOfBytes,
        ULONG Protect);

    NTKERNELAPI VOID MmUnmapIoSpace(PVOID BaseAddress, SIZE_T NumberOfBytes);
}

#ifndef SystemModuleInformation
#define SystemModuleInformation 11
#endif

#ifndef PAGE_READWRITE
#define PAGE_READWRITE 0x04
#endif

typedef struct _RTL_PROCESS_MODULE_INFORMATION {
    HANDLE Section;
    PVOID MappedBase;
    PVOID ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR FullPathName[256];
} RTL_PROCESS_MODULE_INFORMATION, *PRTL_PROCESS_MODULE_INFORMATION;

typedef struct _RTL_PROCESS_MODULES {
    ULONG NumberOfModules;
    RTL_PROCESS_MODULE_INFORMATION Modules[1];
} RTL_PROCESS_MODULES, *PRTL_PROCESS_MODULES;

#define SPOOFER_POOL_TAG 'kcaI'

#ifndef POOL_FLAG_NON_PAGED_EXECUTE
#define POOL_FLAG_NON_PAGED_EXECUTE ((ULONG)0x40)
#endif

static inline PVOID SpooferAllocateExecutable(ULONG Size)
{
    return ExAllocatePool2(POOL_FLAG_NON_PAGED_EXECUTE, Size, SPOOFER_POOL_TAG);
}
#define SEED_LENGTH 20
#define MAX_DISK_INDEX 32

// IOCTL_STORAGE_QUERY_PROPERTY
#ifndef IOCTL_STORAGE_QUERY_PROPERTY
#define IOCTL_STORAGE_QUERY_PROPERTY CTL_CODE(IOCTL_STORAGE_BASE, 0x0500, METHOD_BUFFERED, FILE_ANY_ACCESS)
#endif

// IOCTL_STORAGE_PROTOCOL_COMMAND (NVMe etc.)
#ifndef IOCTL_STORAGE_PROTOCOL_COMMAND
#define IOCTL_STORAGE_PROTOCOL_COMMAND CTL_CODE(IOCTL_STORAGE_BASE, 0x04F0, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#endif

#ifndef IOCTL_ATA_PASS_THROUGH
#define IOCTL_ATA_PASS_THROUGH CTL_CODE(IOCTL_SCSI_BASE, 0x0402, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#endif

#ifndef IOCTL_ATA_PASS_THROUGH_DIRECT
#define IOCTL_ATA_PASS_THROUGH_DIRECT CTL_CODE(IOCTL_SCSI_BASE, 0x0405, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#endif

#ifndef SMART_RCV_DRIVE_DATA
#define SMART_RCV_DRIVE_DATA CTL_CODE(IOCTL_DISK_BASE, 0x0022, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#endif

#ifndef IOCTL_DISK_SMART_SEND_DRIVE_COMMAND
#define IOCTL_DISK_SMART_SEND_DRIVE_COMMAND CTL_CODE(IOCTL_DISK_BASE, 0x0021, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#endif

#ifndef IOCTL_STORAGE_PREDICT_FAILURE
#define IOCTL_STORAGE_PREDICT_FAILURE CTL_CODE(IOCTL_STORAGE_BASE, 0x0440, METHOD_BUFFERED, FILE_READ_ACCESS)
#endif

#ifndef IOCTL_STORAGE_GET_MEDIA_SERIAL_NUMBER
#define IOCTL_STORAGE_GET_MEDIA_SERIAL_NUMBER CTL_CODE(IOCTL_STORAGE_BASE, 0x0304, METHOD_BUFFERED, FILE_READ_ACCESS)
#endif

typedef struct _IOC_REQUEST {
    PVOID Buffer;
    ULONG BufferLength;
    PIO_COMPLETION_ROUTINE OldRoutine;
    PVOID OldContext;
    ULONG DiskIndex;
    ULONG IoControlCode;
    STORAGE_PROPERTY_ID PropertyId;
    BOOLEAN SyncPostProcess;
} IOC_REQUEST, *PIOC_REQUEST;

typedef struct _HOOK_ENTRY {
    PDRIVER_DISPATCH Original;
    PDRIVER_OBJECT DriverObject;
    UNICODE_STRING DriverName;
    UCHAR MajorFunction;
    BOOLEAN Active;
} HOOK_ENTRY, *PHOOK_ENTRY;

typedef DRIVER_DISPATCH* PDRIVER_DISPATCH_PTR;
