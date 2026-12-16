#include "tpm_spoof.h"
#include "hooks.h"
#include "seed.h"
#include "globals.h"

#define IOCTL_TPM_SUBMIT_COMMAND       0x22C00C
#define IOCTL_TPM_SUBMIT_COMMAND_ADMIN 0x22C194

#define TPM_CC_ReadPublic 0x00000173u
#define TPM_CC_NV_Read    0x0000014Eu

#define TPM_EK_HANDLE_RSA   0x81010001u
#define TPM_EK_HANDLE_ECC   0x81010002u
#define TPM_EK_NV_CERT_RSA  0x01C00002u
#define TPM_EK_NV_CERT_ECC  0x01C0000Au
#define TPM_EK_NV_CERT_HI   0x01C00012u
#define TPM_EK_NV_CERT_HI2  0x01C00014u

typedef struct _TPM_IOC_REQUEST {
    PVOID Buffer;
    ULONG BufferLength;
    PIO_COMPLETION_ROUTINE OldRoutine;
    PVOID OldContext;
    ULONG IoControlCode;
    ULONG TpmCommand;
    ULONG TpmParam;
} TPM_IOC_REQUEST, *PTPM_IOC_REQUEST;

static ULONG TpmReadBE32(PCUCHAR Data)
{
    return ((ULONG)Data[0] << 24) | ((ULONG)Data[1] << 16) | ((ULONG)Data[2] << 8) | (ULONG)Data[3];
}

static USHORT TpmReadBE16(PCUCHAR Data)
{
    return (USHORT)(((USHORT)Data[0] << 8) | Data[1]);
}

static BOOLEAN TpmIsEkHandle(ULONG Handle)
{
    return Handle == TPM_EK_HANDLE_RSA || Handle == TPM_EK_HANDLE_ECC;
}

static BOOLEAN TpmIsEkNvIndex(ULONG Index)
{
    return Index == TPM_EK_NV_CERT_RSA ||
        Index == TPM_EK_NV_CERT_ECC ||
        Index == TPM_EK_NV_CERT_HI ||
        Index == TPM_EK_NV_CERT_HI2;
}

static BOOLEAN TpmParseCommand(PCUCHAR Input, ULONG InputLength, PULONG Command, PULONG Param)
{
    if (!Input || InputLength < 10 || !Command || !Param)
        return FALSE;

    *Command = TpmReadBE32(Input + 6);
    *Param = 0;

    switch (*Command) {
    case TPM_CC_ReadPublic:
        if (InputLength >= 14)
            *Param = TpmReadBE32(Input + 10);
        return TRUE;
    case TPM_CC_NV_Read:
        if (InputLength >= 14)
            *Param = TpmReadBE32(Input + 10);
        return TRUE;
    default:
        return TRUE;
    }
}

static NTSTATUS TpmInvokeOldCompletion(PDEVICE_OBJECT Device, PIRP Irp, PVOID Context)
{
    PTPM_IOC_REQUEST request = (PTPM_IOC_REQUEST)Context;
    NTSTATUS status = STATUS_SUCCESS;

    if (Irp->StackCount > 1 && request && request->OldRoutine)
        status = request->OldRoutine(Device, Irp, request->OldContext);

    if (request)
        ExFreePoolWithTag(request, SPOOFER_POOL_TAG);

    return status;
}

static void TpmSpoofReadPublicResponse(PUCHAR Buffer, ULONG Length)
{
    if (!Buffer || Length < 20)
        return;

    if (TpmReadBE32(Buffer + 6) != 0)
        return;

    ULONG offset = 10;
    if (offset + 2 > Length)
        return;

    USHORT pubSize = TpmReadBE16(Buffer + offset);
    offset += 2;

    if (pubSize < 16 || offset + pubSize > Length)
        return;

    ULONG pubEnd = offset + pubSize;
    offset += 8;

    if (offset + 2 > pubEnd)
        return;

    USHORT authPolicySize = TpmReadBE16(Buffer + offset);
    offset += 2;
    if (offset + authPolicySize > pubEnd)
        return;
    offset += authPolicySize;

    if (offset + 14 > pubEnd)
        return;
    offset += 14;

    if (offset + 2 > pubEnd)
        return;

    USHORT uniqueSize = TpmReadBE16(Buffer + offset);
    offset += 2;

    if (uniqueSize < 32 || offset + uniqueSize > pubEnd)
        return;

    SeedFillTpmEkBinary(0, Buffer + offset, uniqueSize);
    VLOG("TPM ReadPublic EK unique patched len=%u", uniqueSize);
}

static void TpmSpoofNvReadResponse(PUCHAR Buffer, ULONG Length)
{
    if (!Buffer || Length < 16)
        return;

    if (TpmReadBE32(Buffer + 6) != 0)
        return;

    ULONG offset = 10;
    if (offset + 2 > Length)
        return;

    USHORT dataSize = TpmReadBE16(Buffer + offset);
    offset += 2;

    if (dataSize < 64 || offset + dataSize > Length)
        return;

    ULONG skip = min(32UL, dataSize);
    SeedFillTpmEkBinary(1, Buffer + offset + skip, dataSize - skip);
    VLOG("TPM NV_Read EK cert patched len=%u", dataSize);
}

static void TpmSpoofResponseBuffer(PTPM_IOC_REQUEST Request)
{
    if (!Request || !Request->Buffer || Request->BufferLength < 10)
        return;

    if (TpmReadBE32((PUCHAR)Request->Buffer + 6) != 0)
        return;

    switch (Request->TpmCommand) {
    case TPM_CC_ReadPublic:
        if (TpmIsEkHandle(Request->TpmParam))
            TpmSpoofReadPublicResponse((PUCHAR)Request->Buffer, Request->BufferLength);
        break;
    case TPM_CC_NV_Read:
        if (TpmIsEkNvIndex(Request->TpmParam))
            TpmSpoofNvReadResponse((PUCHAR)Request->Buffer, Request->BufferLength);
        break;
    default:
        break;
    }
}

static NTSTATUS TpmCompletionDeviceControl(PDEVICE_OBJECT Device, PIRP Irp, PVOID Context)
{
    PTPM_IOC_REQUEST request = (PTPM_IOC_REQUEST)Context;

    if (request && NT_SUCCESS(Irp->IoStatus.Status)) {
        if (Irp->IoStatus.Information > 0 && Irp->IoStatus.Information <= request->BufferLength)
            request->BufferLength = (ULONG)Irp->IoStatus.Information;

        TpmSpoofResponseBuffer(request);
    }

    return TpmInvokeOldCompletion(Device, Irp, Context);
}

static BOOLEAN TpmInstallCompletion(
    PIO_STACK_LOCATION Ioc,
    PIRP Irp,
    ULONG IoControlCode,
    PCUCHAR Input,
    ULONG InputLength)
{
    PTPM_IOC_REQUEST request = (PTPM_IOC_REQUEST)ExAllocatePool2(
        POOL_FLAG_NON_PAGED,
        sizeof(TPM_IOC_REQUEST),
        SPOOFER_POOL_TAG);

    if (!request) {
        VLOGE("TPM alloc TPM_IOC_REQUEST failed IOCTL=0x%08X", IoControlCode);
        return FALSE;
    }

    RtlZeroMemory(request, sizeof(*request));
    request->Buffer = Irp->AssociatedIrp.SystemBuffer;
    request->BufferLength = Ioc->Parameters.DeviceIoControl.OutputBufferLength;
    request->IoControlCode = IoControlCode;

    if (Input && InputLength >= 10)
        TpmParseCommand(Input, InputLength, &request->TpmCommand, &request->TpmParam);

    request->OldRoutine = Ioc->CompletionRoutine;
    request->OldContext = Ioc->Context;
    Ioc->CompletionRoutine = TpmCompletionDeviceControl;
    Ioc->Context = request;
    Ioc->Control = SL_INVOKE_ON_SUCCESS | SL_INVOKE_ON_ERROR | SL_INVOKE_ON_CANCEL;

    return TRUE;
}

static BOOLEAN TpmShouldHookIoctl(ULONG IoControlCode, PIRP Irp, PIO_STACK_LOCATION Ioc)
{
    if (IoControlCode != IOCTL_TPM_SUBMIT_COMMAND && IoControlCode != IOCTL_TPM_SUBMIT_COMMAND_ADMIN)
        return FALSE;

    if (!Irp->AssociatedIrp.SystemBuffer)
        return FALSE;

    ULONG inputLength = Ioc->Parameters.DeviceIoControl.InputBufferLength;
    if (inputLength < 10)
        return FALSE;

    ULONG command = 0;
    ULONG param = 0;
    if (!TpmParseCommand((PCUCHAR)Irp->AssociatedIrp.SystemBuffer, inputLength, &command, &param))
        return FALSE;

    if (command == TPM_CC_ReadPublic && TpmIsEkHandle(param))
        return TRUE;
    if (command == TPM_CC_NV_Read && TpmIsEkNvIndex(param))
        return TRUE;

    return FALSE;
}

NTSTATUS TpmHookDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PDRIVER_DISPATCH original = TpmGetOriginalDeviceControl();
    if (!original)
        return STATUS_INVALID_DEVICE_REQUEST;

    PIO_STACK_LOCATION ioc = IoGetCurrentIrpStackLocation(Irp);
    ULONG code = ioc->Parameters.DeviceIoControl.IoControlCode;

    InterlockedIncrement(&g_HookDepth);
    if (g_HookDepth > 1) {
        InterlockedDecrement(&g_HookDepth);
        return original(DeviceObject, Irp);
    }

    if (TpmShouldHookIoctl(code, Irp, ioc)) {
        PCUCHAR input = (PCUCHAR)Irp->AssociatedIrp.SystemBuffer;
        ULONG inputLength = ioc->Parameters.DeviceIoControl.InputBufferLength;

        if (!TpmInstallCompletion(ioc, Irp, code, input, inputLength))
            VLOGE("TPM hook IOCTL 0x%08X: failed to install completion", code);
        else
            VLOG("TPM hook IOCTL 0x%08X cmd=0x%08X param=0x%08X", code,
                TpmReadBE32(input + 6), inputLength >= 14 ? TpmReadBE32(input + 10) : 0);
    }

    NTSTATUS status = original(DeviceObject, Irp);
    InterlockedDecrement(&g_HookDepth);
    return status;
}

PDRIVER_DISPATCH TpmGetOriginalDeviceControl(void)
{
    return g_TpmDeviceControlHook.Original;
}