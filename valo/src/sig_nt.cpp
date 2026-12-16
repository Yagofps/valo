#include "sig_nt.h"
#include "globals.h"
#include "sig.h"

static PVOID SigResolveRipRelative(PUCHAR Instruction, ULONG InstructionLength, ULONG DispOffset)
{
    LONG displacement = *(PLONG)(Instruction + DispOffset);
    return Instruction + InstructionLength + displacement;
}

static PVOID SigResolveGlobalRef(
    PVOID Function,
    ULONG ScanSize,
    const char* Pattern,
    ULONG InstructionLength,
    ULONG DispOffset)
{
    if (!Function || !Pattern)
        return nullptr;

    PUCHAR match = (PUCHAR)SigFindInRange(Function, ScanSize, Pattern);
    if (!match)
        return nullptr;

    return SigResolveRipRelative(match, InstructionLength, DispOffset);
}

BOOLEAN SigGetNtoskrnlModule(PVOID* ImageBase, PULONG ImageSize)
{
    if (!ImageBase || !ImageSize)
        return FALSE;

    *ImageBase = nullptr;
    *ImageSize = 0;

    ULONG bytes = 0;
    NTSTATUS status = ZwQuerySystemInformation(SystemModuleInformation, nullptr, 0, &bytes);
    if (bytes == 0)
        return FALSE;

    PRTL_PROCESS_MODULES modules = (PRTL_PROCESS_MODULES)ExAllocatePool2(POOL_FLAG_NON_PAGED, bytes, SPOOFER_POOL_TAG);
    if (!modules)
        return FALSE;

    status = ZwQuerySystemInformation(SystemModuleInformation, modules, bytes, &bytes);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(modules, SPOOFER_POOL_TAG);
        return FALSE;
    }

    for (ULONG i = 0; i < modules->NumberOfModules; ++i) {
        PRTL_PROCESS_MODULE_INFORMATION mod = &modules->Modules[i];
        PCHAR name = (PCHAR)mod->FullPathName + mod->OffsetToFileName;

        if (_stricmp(name, "ntoskrnl.exe") == 0 || _stricmp(name, "ntkrnlmp.exe") == 0) {
            *ImageBase = mod->ImageBase;
            *ImageSize = mod->ImageSize;
            ExFreePoolWithTag(modules, SPOOFER_POOL_TAG);
            return TRUE;
        }
    }

    ExFreePoolWithTag(modules, SPOOFER_POOL_TAG);
    return FALSE;
}

PVOID SigFindInNtoskrnl(const char* Pattern)
{
    PVOID base = nullptr;
    ULONG size = 0;

    if (!SigGetNtoskrnlModule(&base, &size))
        return nullptr;

    return SigFindInModule(base, size, Pattern);
}

BOOLEAN SigResolveNtosSmbiosGlobals(
    PPHYSICAL_ADDRESS PhysicalAddress,
    PULONG TableLength,
    PVOID* SysIdUuidGlobal)
{
    PVOID getTable = SigFindInNtoskrnl(g_SigWmipGetSMBiosTableData);
    PVOID getSysIds = SigFindInNtoskrnl(g_SigWmipGetSysIds);

    LOG("[SpooferDriver] SigValidate: WmipGetSMBiosTableData=%p WmipGetSysIds=%p",
        getTable, getSysIds);

    if (!getTable)
        return FALSE;

    // 48 8B 0D disp32  -> REX + opcode + modrm, disp at +3
    PVOID physGlobal = SigResolveGlobalRef(getTable, 0xF8, g_SigNtosSmbiosPhysRef, 7, 3);
    // 8B 05 disp32      -> opcode + modrm, disp at +2
    PVOID lengthGlobal = SigResolveGlobalRef(getTable, 0xF8, g_SigNtosSmbiosLengthRef, 6, 2);

    if (!physGlobal || !lengthGlobal)
        return FALSE;

    if (PhysicalAddress)
        *PhysicalAddress = *(PPHYSICAL_ADDRESS)physGlobal;

    if (TableLength)
        *TableLength = *(PULONG)lengthGlobal;

    if (SysIdUuidGlobal) {
        *SysIdUuidGlobal = nullptr;
        if (getSysIds) {
            PVOID uuidGlobal = SigResolveGlobalRef(getSysIds, 0x2BB, g_SigNtosWmipSysIdUuidRef, 7, 3);
            if (uuidGlobal)
                *SysIdUuidGlobal = uuidGlobal;
        }
    }

    LOG("[SpooferDriver] SigValidate: SMBiosPhysGlobal=%p SMBiosLenGlobal=%p SysIdUuidGlobal=%p",
        physGlobal, lengthGlobal, SysIdUuidGlobal ? *SysIdUuidGlobal : nullptr);

    return TRUE;
}
