#include "smbios_spoof.h"
#include "seed.h"
#include "globals.h"

typedef struct _REG_PATCH_ENTRY {
    PCWSTR ValueName;
    ULONG SmbiosType;
    ULONG FieldId;
} REG_PATCH_ENTRY, *PREG_PATCH_ENTRY;

static const REG_PATCH_ENTRY g_RegBiosSerials[] = {
    { L"SystemSerialNumber", 1, 7 },
    { L"BaseBoardSerialNumber", 2, 7 },
    { L"ChassisSerialNumber", 3, 7 },
    { L"SystemUUID", 1, 90 },
    { nullptr, 0, 0 }
};

static NTSTATUS RegOpenPath(PCWSTR Path, ACCESS_MASK Access, PHANDLE KeyHandle)
{
    UNICODE_STRING path = {};
    OBJECT_ATTRIBUTES objectAttributes = {};

    RtlInitUnicodeString(&path, Path);
    InitializeObjectAttributes(
        &objectAttributes,
        &path,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        nullptr,
        nullptr);

    return ZwOpenKey(KeyHandle, Access, &objectAttributes);
}

static NTSTATUS RegPatchWideValue(HANDLE Key, PCWSTR ValueName, ULONG SmbiosType, ULONG FieldId)
{
    UNICODE_STRING valueName = {};
    UCHAR buffer[512] = {};
    ULONG resultLength = 0;

    RtlInitUnicodeString(&valueName, ValueName);

    NTSTATUS status = ZwQueryValueKey(
        Key,
        &valueName,
        KeyValuePartialInformation,
        buffer,
        sizeof(buffer),
        &resultLength);

    if (!NT_SUCCESS(status))
        return status;

    PKEY_VALUE_PARTIAL_INFORMATION info = (PKEY_VALUE_PARTIAL_INFORMATION)buffer;
    if (info->Type != REG_SZ && info->Type != REG_EXPAND_SZ)
        return STATUS_NOT_SUPPORTED;

    if (info->DataLength < sizeof(WCHAR))
        return STATUS_SUCCESS;

    PWSTR original = (PWSTR)info->Data;
    ULONG charCount = info->DataLength / sizeof(WCHAR);
    if (charCount > 0 && original[charCount - 1] == L'\0')
        --charCount;

    if (charCount == 0 || SmbiosIsPlaceholderWide(original, charCount)) {
        VLOG("REG skipped placeholder %ws", ValueName);
        return STATUS_SUCCESS;
    }

    ANSI_STRING ansiOriginal = {};
    UNICODE_STRING wideOriginal = {};
    wideOriginal.Buffer = original;
    wideOriginal.Length = (USHORT)(charCount * sizeof(WCHAR));
    wideOriginal.MaximumLength = wideOriginal.Length;

    status = RtlUnicodeStringToAnsiString(&ansiOriginal, &wideOriginal, TRUE);
    if (!NT_SUCCESS(status))
        return status;

    CHAR spoofed[256] = {};
    SeedGetSmbiosSerialMatched(
        SmbiosType,
        0,
        FieldId,
        ansiOriginal.Buffer,
        ansiOriginal.Length,
        spoofed,
        sizeof(spoofed));
    RtlFreeAnsiString(&ansiOriginal);

    ANSI_STRING ansiSpoofed = {};
    UNICODE_STRING wideSpoofed = {};
    WCHAR wideBuf[256] = {};

    RtlInitAnsiString(&ansiSpoofed, spoofed);
    wideSpoofed.Buffer = wideBuf;
    wideSpoofed.MaximumLength = sizeof(wideBuf);

    status = RtlAnsiStringToUnicodeString(&wideSpoofed, &ansiSpoofed, FALSE);
    if (!NT_SUCCESS(status))
        return status;

    ULONG writeBytes = wideSpoofed.Length + sizeof(WCHAR);
    status = ZwSetValueKey(Key, &valueName, 0, REG_SZ, wideBuf, writeBytes);
    if (NT_SUCCESS(status))
        VLOG("REG patched %ws", ValueName);

    return status;
}

static NTSTATUS RegPatchBiosKey(void)
{
    HANDLE key = nullptr;
    NTSTATUS status = RegOpenPath(
        L"\\Registry\\Machine\\Hardware\\Description\\System\\BIOS",
        KEY_READ | KEY_WRITE,
        &key);

    if (!NT_SUCCESS(status)) {
        VLOGE("REG: failed to open BIOS key: 0x%08X", status);
        return status;
    }

    for (ULONG i = 0; g_RegBiosSerials[i].ValueName; ++i) {
        NTSTATUS patchStatus = RegPatchWideValue(
            key,
            g_RegBiosSerials[i].ValueName,
            g_RegBiosSerials[i].SmbiosType,
            g_RegBiosSerials[i].FieldId);

        if (!NT_SUCCESS(patchStatus) && patchStatus != STATUS_OBJECT_NAME_NOT_FOUND)
            VLOGE("REG: patch %ws failed: 0x%08X", g_RegBiosSerials[i].ValueName, patchStatus);
    }

    ZwClose(key);
    return STATUS_SUCCESS;
}

NTSTATUS RegistryPatchHardwareDescription(void)
{
    LOG("[SpooferDriver] Registry patch: HARDWARE\\DESCRIPTION\\System\\BIOS");

    NTSTATUS status = RegPatchBiosKey();
    if (NT_SUCCESS(status))
        LOG("[SpooferDriver] Registry SMBIOS mirror patch complete");

    return status;
}
