#include "hooks.h"
#include "disk_spoof.h"
#include "tpm_spoof.h"
#include "globals.h"

static NTSTATUS HooksInstallDriverHook(
    const wchar_t* DriverName,
    PHOOK_ENTRY Entry,
    UCHAR MajorFunction,
    PDRIVER_DISPATCH HookHandler)
{
    UNICODE_STRING name = {};
    RtlInitUnicodeString(&name, DriverName);

    PDRIVER_OBJECT driverObject = nullptr;
    NTSTATUS status = ObReferenceObjectByName(
        &name,
        OBJ_CASE_INSENSITIVE,
        nullptr,
        0,
        *IoDriverObjectType,
        KernelMode,
        nullptr,
        (PVOID*)&driverObject);

    if (!NT_SUCCESS(status) || !driverObject) {
        LOG("[SpooferDriver] Failed to reference %ws: 0x%08X", DriverName, status);
        return status;
    }

    Entry->DriverObject = driverObject;
    Entry->DriverName = name;
    Entry->MajorFunction = MajorFunction;
    Entry->Original = (PDRIVER_DISPATCH)InterlockedExchangePointer(
        (PVOID*)&driverObject->MajorFunction[MajorFunction],
        (PVOID)HookHandler);
    Entry->Active = TRUE;

    LOG("[SpooferDriver] Hooked %ws MajorFunction[%u] (orig=%p)",
        DriverName, MajorFunction, Entry->Original);
    ObDereferenceObject(driverObject);
    return STATUS_SUCCESS;
}

static void HooksRemoveDriverHook(PHOOK_ENTRY Entry)
{
    if (!Entry->Active || !Entry->Original)
        return;

    UNICODE_STRING name = Entry->DriverName;
    PDRIVER_OBJECT driverObject = nullptr;
    NTSTATUS status = ObReferenceObjectByName(
        &name,
        OBJ_CASE_INSENSITIVE,
        nullptr,
        0,
        *IoDriverObjectType,
        KernelMode,
        nullptr,
        (PVOID*)&driverObject);

    if (NT_SUCCESS(status) && driverObject) {
        InterlockedExchangePointer(
            (PVOID*)&driverObject->MajorFunction[Entry->MajorFunction],
            (PVOID)Entry->Original);
        ObDereferenceObject(driverObject);
    }

    Entry->Active = FALSE;
    Entry->Original = nullptr;
    Entry->DriverObject = nullptr;
}

NTSTATUS HooksInstallAll(void)
{
    NTSTATUS status = HooksInstallDriverHook(
        L"\\Driver\\Disk",
        &g_DiskDeviceControlHook,
        IRP_MJ_DEVICE_CONTROL,
        DiskHookDeviceControl);

    if (!NT_SUCCESS(status))
        return status;

    status = HooksInstallDriverHook(
        L"\\Driver\\Disk",
        &g_DiskSystemControlHook,
        IRP_MJ_SYSTEM_CONTROL,
        DiskHookSystemControl);

    if (!NT_SUCCESS(status)) {
        HooksRemoveDriverHook(&g_DiskDeviceControlHook);
        return status;
    }

    status = HooksInstallDriverHook(
        L"\\Driver\\TPM",
        &g_TpmDeviceControlHook,
        IRP_MJ_DEVICE_CONTROL,
        TpmHookDeviceControl);

    if (!NT_SUCCESS(status)) {
        LOG("[SpooferDriver] WARNING: TPM hook install failed: 0x%08X", status);
    }

    return STATUS_SUCCESS;
}

void HooksRemoveAll(void)
{
    HooksRemoveDriverHook(&g_TpmDeviceControlHook);
    HooksRemoveDriverHook(&g_DiskSystemControlHook);
    HooksRemoveDriverHook(&g_DiskDeviceControlHook);
}

BOOLEAN HooksChangeIoc(
    PIO_STACK_LOCATION Ioc,
    PIRP Irp,
    PIO_COMPLETION_ROUTINE Routine,
    ULONG DiskIndex,
    ULONG IoControlCode,
    STORAGE_PROPERTY_ID PropertyId)
{
    PIOC_REQUEST request = (PIOC_REQUEST)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(IOC_REQUEST), SPOOFER_POOL_TAG);
    if (!request) {
        VLOGE("alloc IOC_REQUEST failed IOCTL=0x%08X disk=%u", IoControlCode, DiskIndex);
        return FALSE;
    }

    request->Buffer = Irp->AssociatedIrp.SystemBuffer;
    request->BufferLength = Ioc->Parameters.DeviceIoControl.OutputBufferLength;
    request->OldRoutine = Ioc->CompletionRoutine;
    request->OldContext = Ioc->Context;
    request->DiskIndex = DiskIndex;
    request->IoControlCode = IoControlCode;
    request->PropertyId = PropertyId;
    request->SyncPostProcess = FALSE;

    Ioc->Control = SL_INVOKE_ON_SUCCESS | SL_INVOKE_ON_ERROR | SL_INVOKE_ON_CANCEL;
    Ioc->Context = request;
    Ioc->CompletionRoutine = Routine;

    return TRUE;
}

PDRIVER_DISPATCH HooksGetOriginalDiskDeviceControl(void)
{
    return g_DiskDeviceControlHook.Original;
}

PDRIVER_DISPATCH HooksGetOriginalDiskSystemControl(void)
{
    return g_DiskSystemControlHook.Original;
}
