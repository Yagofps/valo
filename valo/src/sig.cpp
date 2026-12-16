#include "sig.h"
#include "globals.h"

static BOOLEAN SigParseHexByte(const char* pattern, PUCHAR outByte, const char** next)
{
    while (*pattern == ' ')
        ++pattern;

    if (*pattern == '\0')
        return FALSE;

    if (*pattern == '?') {
        *outByte = 0;
        *next = pattern + ((*pattern && pattern[1] == '?') ? 2 : 1);
        while (**next == ' ')
            ++(*next);
        return TRUE;
    }

    if (!pattern[0] || !pattern[1])
        return FALSE;

    char hex[3] = { pattern[0], pattern[1], '\0' };
    ULONG value = 0;
    if (!NT_SUCCESS(RtlCharToInteger(hex, 16, &value)))
        return FALSE;

    *outByte = (UCHAR)value;
    *next = pattern + 2;
    while (**next == ' ')
        ++(*next);
    return TRUE;
}

static BOOLEAN SigMatchAt(PUCHAR data, ULONG remaining, const char* pattern)
{
    const char* current = pattern;

    while (*current) {
        UCHAR expected = 0;
        BOOLEAN isWildcard = FALSE;

        while (*current == ' ')
            ++current;

        if (*current == '\0')
            break;

        if (*current == '?') {
            isWildcard = TRUE;
            current += (*current && current[1] == '?') ? 2 : 1;
            while (*current == ' ')
                ++current;
        } else {
            if (!SigParseHexByte(current, &expected, &current))
                return FALSE;
        }

        if (remaining == 0)
            return FALSE;

        if (!isWildcard && *data != expected)
            return FALSE;

        ++data;
        --remaining;
    }

    return TRUE;
}

static PVOID SigScanRange(PUCHAR start, ULONG size, const char* pattern)
{
    if (!start || !size || !pattern)
        return nullptr;

    for (ULONG i = 0; i < size; ++i) {
        if (SigMatchAt(start + i, size - i, pattern))
            return start + i;
    }

    return nullptr;
}

PVOID SigFindInRange(PVOID Start, ULONG Size, const char* Pattern)
{
    return SigScanRange((PUCHAR)Start, Size, Pattern);
}

PVOID SigFindInModule(PVOID ModuleBase, ULONG ModuleSize, const char* Pattern)
{
    if (!ModuleBase || !ModuleSize || !Pattern)
        return nullptr;

    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)ModuleBase;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return nullptr;

    PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)((PUCHAR)ModuleBase + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return nullptr;

    PIMAGE_SECTION_HEADER section = IMAGE_FIRST_SECTION(nt);
    for (USHORT i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++section) {
        if (section->Characteristics & IMAGE_SCN_MEM_EXECUTE) {
            PVOID found = SigScanRange(
                (PUCHAR)ModuleBase + section->VirtualAddress,
                section->Misc.VirtualSize,
                Pattern);
            if (found)
                return found;
        }
    }

    return SigScanRange((PUCHAR)ModuleBase, ModuleSize, Pattern);
}

PVOID SigFindInDriver(const wchar_t* DriverName, const char* Pattern)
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

    if (!NT_SUCCESS(status) || !driverObject)
        return nullptr;

    PVOID base = driverObject->DriverStart;
    ULONG size = driverObject->DriverSize;
    ObDereferenceObject(driverObject);

    return SigFindInModule(base, size, Pattern);
}

BOOLEAN SigValidateDiskModule(void)
{
    PVOID deviceControl = SigFindInDriver(L"\\Driver\\Disk", g_SigDiskDeviceControl);
    PVOID smartReceive = SigFindInDriver(L"\\Driver\\Disk", g_SigDiskIoctlSmartReceive);
    PVOID smartSend = SigFindInDriver(L"\\Driver\\Disk", g_SigDiskIoctlSmartSend);

    LOG("[SpooferDriver] SigValidate: DiskDeviceControl=%p SmartReceive=%p SmartSend=%p",
        deviceControl, smartReceive, smartSend);

    return deviceControl && smartReceive && smartSend;
}

BOOLEAN SigValidateTpmModule(void)
{
    PVOID deviceControl = SigFindInDriver(L"\\Driver\\TPM", g_SigTpmEvtIoDeviceControl);
    PVOID stackSubmit = SigFindInDriver(L"\\Driver\\TPM", g_SigTpmStackSubmit);
    PVOID obtainResult = SigFindInDriver(L"\\Driver\\TPM", g_SigTpmObtainResult);
    PVOID completeRequest = SigFindInDriver(L"\\Driver\\TPM", g_SigTpmCompleteTpm20Request);

    LOG("[SpooferDriver] SigValidate: TpmEvtIoDeviceControl=%p TpmStackSubmit=%p ObtainResult=%p CompleteTpm20Request=%p",
        deviceControl, stackSubmit, obtainResult, completeRequest);

    return deviceControl && stackSubmit && obtainResult;
}
