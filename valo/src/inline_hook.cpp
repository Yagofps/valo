#include "inline_hook.h"

static VOID InlineHookWriteProtected(PVOID Address, PVOID Buffer, ULONG Size)
{
    PMDL mdl = IoAllocateMdl(Address, Size, FALSE, FALSE, nullptr);
    if (!mdl)
        return;

    __try {
        MmProbeAndLockPages(mdl, KernelMode, IoReadAccess);
        PVOID mapped = MmMapLockedPagesSpecifyCache(
            mdl,
            KernelMode,
            MmNonCached,
            nullptr,
            FALSE,
            NormalPagePriority);
        if (mapped) {
            RtlCopyMemory(mapped, Buffer, Size);
            MmUnmapLockedPages(mapped, mdl);
        }
        MmUnlockPages(mdl);
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
    }

    IoFreeMdl(mdl);
}

static VOID InlineHookBuildJump(PUCHAR Buffer, PVOID Destination)
{
    Buffer[0] = 0xFF;
    Buffer[1] = 0x25;
    *(PULONG)(Buffer + 2) = 0;
    *(PVOID*)(Buffer + 6) = Destination;
}

static VOID InlineHookBuildTrampoline(PINLINE_HOOK_ENTRY Entry)
{
    PUCHAR trampoline = (PUCHAR)Entry->Trampoline;
    RtlCopyMemory(trampoline, Entry->OriginalBytes, Entry->PatchLength);
    InlineHookBuildJump(trampoline + Entry->PatchLength, (PUCHAR)Entry->Target + Entry->PatchLength);
    Entry->TrampolineLength = Entry->PatchLength + 14;
}

NTSTATUS InlineHookInstall(PINLINE_HOOK_ENTRY Entry, PVOID Target, PVOID Handler, ULONG PatchLength)
{
    if (!Entry || !Target || !Handler || PatchLength < 14 || PatchLength > sizeof(Entry->OriginalBytes))
        return STATUS_INVALID_PARAMETER;

    RtlZeroMemory(Entry, sizeof(*Entry));

    ULONG allocSize = PatchLength + 14;
    PVOID trampoline = SpooferAllocateExecutable(allocSize);
    if (!trampoline)
        return STATUS_INSUFFICIENT_RESOURCES;

    RtlCopyMemory(Entry->OriginalBytes, Target, PatchLength);

    Entry->Target = Target;
    Entry->Handler = Handler;
    Entry->Trampoline = trampoline;
    Entry->PatchLength = PatchLength;

    InlineHookBuildTrampoline(Entry);

    UCHAR patch[32] = {};
    InlineHookBuildJump(patch, Handler);
    for (ULONG i = 14; i < PatchLength; ++i)
        patch[i] = 0x90;

    InlineHookWriteProtected(Target, patch, PatchLength);
    Entry->Active = TRUE;
    return STATUS_SUCCESS;
}

void InlineHookRemove(PINLINE_HOOK_ENTRY Entry)
{
    if (!Entry || !Entry->Active || !Entry->Target)
        return;

    InlineHookWriteProtected(Entry->Target, Entry->OriginalBytes, Entry->PatchLength);
    if (Entry->Trampoline) {
        ExFreePoolWithTag(Entry->Trampoline, SPOOFER_POOL_TAG);
        Entry->Trampoline = nullptr;
    }

    Entry->Active = FALSE;
}
