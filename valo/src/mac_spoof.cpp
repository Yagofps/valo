#include "mac_spoof.h"
#include "inline_hook.h"
#include "sig_ndis.h"
#include "ndis_offsets.h"
#include "seed.h"
#include "globals.h"

#define OID_802_3_PERMANENT_ADDRESS 0x01010101u
#define OID_802_3_CURRENT_ADDRESS   0x01010102u

#define MAC_LENGTH 6u
#define MAX_MAC_ADAPTERS 32u

typedef UCHAR(__fastcall* FN_NDIS_IF_UPDATE_CURRENT_MAC)(PVOID IfBlock, PVOID PhysAddr);
typedef LONG(__fastcall* FN_NDIS_GET_MINIPORT_INFO)(
    PVOID Miniport,
    PVOID Attrs,
    int* OpStatus,
    UCHAR* PartialSuccess,
    int* ConfigStatus);

static NDIS_LAYOUT g_NdisLayout = {};
static PVOID g_NdisMiniportListHead = nullptr;
static PVOID g_NdisMiniportListLock = nullptr;

static INLINE_HOOK_ENTRY g_NdisOidPreEthHook = {};
static INLINE_HOOK_ENTRY g_NdisIfUpdateMacHook = {};
static INLINE_HOOK_ENTRY g_NdisGetMiniportInfoHook = {};

static FN_NDIS_IF_UPDATE_CURRENT_MAC g_OrigNdisIfUpdateMac = nullptr;
static PVOID g_IfUpdatePassthrough = nullptr;

static FN_NDIS_GET_MINIPORT_INFO g_OrigNdisGetMiniportInfo = nullptr;
static PVOID g_GetMiniportInfoPassthrough = nullptr;

static PVOID g_SpoofedMiniports[MAX_MAC_ADAPTERS] = {};
static ULONG g_SpoofedIfIndex[MAX_MAC_ADAPTERS] = {};
static ULONG g_SpoofedAdapterCount = 0;

static volatile LONG g_MacAdapterCount = 0;

static BOOLEAN MacIsKernelPointer(PVOID Ptr)
{
    return Ptr != nullptr && (ULONG_PTR)Ptr >= (ULONG_PTR)MmSystemRangeStart;
}

static BOOLEAN MacIsInsideNdisImage(PVOID Ptr)
{
    PVOID imageBase = nullptr;
    ULONG imageSize = 0;

    if (!Ptr || !SigGetNdisModule(&imageBase, &imageSize))
        return FALSE;

    return (PUCHAR)Ptr >= (PUCHAR)imageBase &&
        (PUCHAR)Ptr < (PUCHAR)imageBase + imageSize;
}

static BOOLEAN MacIsReadable(PVOID Address, ULONG Size)
{
    PUCHAR start = nullptr;
    PUCHAR end = nullptr;

    if (!MacIsKernelPointer(Address) || Size == 0)
        return FALSE;

    start = (PUCHAR)Address;
    end = start + Size - 1;

    if (!MmIsAddressValid(start))
        return FALSE;
    if (end != start && !MmIsAddressValid(end))
        return FALSE;

    return TRUE;
}

static BOOLEAN MacIsVirtualOui(PCUCHAR Mac, ULONG Length)
{
    if (!Mac || Length < 3)
        return TRUE;

    if (Mac[0] == 0x0A && Mac[1] == 0x00 && Mac[2] == 0x27)
        return TRUE;
    if (Mac[0] == 0x00 && Mac[1] == 0x15 && Mac[2] == 0x5D)
        return TRUE;
    if (Mac[0] == 0x00 && Mac[1] == 0x50 && Mac[2] == 0x56)
        return TRUE;
    return FALSE;
}

static BOOLEAN MacIsValidAttrs(PVOID Attrs)
{
    return Attrs &&
        MacIsKernelPointer(Attrs) &&
        !MacIsInsideNdisImage(Attrs) &&
        MacIsReadable(Attrs, g_NdisLayout.AttrPermanentMacAddressOffset + MAC_LENGTH);
}

static PVOID MacGetGeneralAttributes(PVOID Miniport)
{
    PVOID attrs = nullptr;

    if (!Miniport || !g_NdisLayout.MiniportGeneralAttributesOffset)
        return nullptr;

    if (!MacIsReadable((PUCHAR)Miniport + g_NdisLayout.MiniportGeneralAttributesOffset, sizeof(PVOID)))
        return nullptr;

    attrs = *(PVOID*)((PUCHAR)Miniport + g_NdisLayout.MiniportGeneralAttributesOffset);
    if (!MacIsValidAttrs(attrs))
        return nullptr;

    return attrs;
}

static BOOLEAN MacIsValidIfBlock(PVOID IfBlock)
{
    return IfBlock &&
        MacIsKernelPointer(IfBlock) &&
        !MacIsInsideNdisImage(IfBlock) &&
        MacIsReadable(IfBlock, g_NdisLayout.IfPhysAddressOffset + MAC_LENGTH);
}

static PVOID MacGetIfBlockFromMiniport(PVOID Miniport)
{
    PVOID filter = nullptr;
    PVOID ifBlock = nullptr;

    if (!Miniport)
        return nullptr;

    if (MacIsReadable((PUCHAR)Miniport + g_NdisLayout.MiniportHighestFilterOffset, sizeof(PVOID))) {
        filter = *(PVOID*)((PUCHAR)Miniport + g_NdisLayout.MiniportHighestFilterOffset);
        if (filter && MacIsReadable((PUCHAR)filter + g_NdisLayout.FilterIfBlockOffset, sizeof(PVOID)))
            ifBlock = *(PVOID*)((PUCHAR)filter + g_NdisLayout.FilterIfBlockOffset);
    }

    if (!MacIsValidIfBlock(ifBlock))
        return nullptr;

    return ifBlock;
}

static PVOID MacFindMiniportForIfBlock(PVOID IfBlock)
{
    PVOID current = nullptr;

    if (!IfBlock || !g_NdisMiniportListHead)
        return nullptr;

    if (!MacIsReadable(g_NdisMiniportListHead, sizeof(PVOID)))
        return nullptr;

    current = *(PVOID*)g_NdisMiniportListHead;
    while (current) {
        if (MacGetGeneralAttributes(current) == IfBlock)
            return current;
        if (MacGetIfBlockFromMiniport(current) == IfBlock)
            return current;

        if (!MacIsReadable((PUCHAR)current + g_NdisLayout.MiniportNextGlobalOffset, sizeof(PVOID)))
            break;

        current = *(PVOID*)((PUCHAR)current + g_NdisLayout.MiniportNextGlobalOffset);
    }

    return nullptr;
}

static ULONG MacGetMiniportIfIndex(PVOID Miniport)
{
    if (!Miniport || !g_NdisLayout.MiniportIfIndexOffset)
        return 0;

    if (!MacIsReadable((PUCHAR)Miniport + g_NdisLayout.MiniportIfIndexOffset, sizeof(ULONG)))
        return 0;

    return *(PULONG)((PUCHAR)Miniport + g_NdisLayout.MiniportIfIndexOffset);
}

static ULONG MacGetAdapterIndexFromMiniport(PVOID Miniport)
{
    PVOID listHead = nullptr;
    PVOID current = nullptr;
    ULONG index = 0;

    if (!Miniport || !g_NdisMiniportListHead)
        return 0;

    listHead = *(PVOID*)g_NdisMiniportListHead;
    current = listHead;

    while (current) {
        if (current == Miniport)
            return index;

        current = *(PVOID*)((PUCHAR)current + g_NdisLayout.MiniportNextGlobalOffset);
        ++index;
        if (index >= MAX_MAC_ADAPTERS)
            break;
    }

    return index % MAX_MAC_ADAPTERS;
}

static LONG MacFindSpoofedMiniportSlot(PVOID Miniport)
{
    if (!Miniport)
        return -1;

    for (ULONG i = 0; i < g_SpoofedAdapterCount; ++i) {
        if (g_SpoofedMiniports[i] == Miniport)
            return (LONG)i;
    }

    return -1;
}

static LONG MacFindSlotByIfIndex(ULONG IfIndex)
{
    if (IfIndex == 0)
        return -1;

    for (ULONG i = 0; i < g_SpoofedAdapterCount; ++i) {
        if (g_SpoofedIfIndex[i] == IfIndex)
            return (LONG)i;
    }

    return -1;
}

static ULONG MacGetStableAdapterIndex(PVOID Miniport)
{
    LONG slot = MacFindSpoofedMiniportSlot(Miniport);
    ULONG ifIndex = 0;

    if (slot >= 0)
        return (ULONG)slot;

    ifIndex = MacGetMiniportIfIndex(Miniport);
    slot = MacFindSlotByIfIndex(ifIndex);
    if (slot >= 0) {
        g_SpoofedMiniports[slot] = Miniport;
        return (ULONG)slot;
    }

    return MacGetAdapterIndexFromMiniport(Miniport);
}

static BOOLEAN MacShouldSpoofMiniport(PVOID Miniport)
{
    PVOID attrs = MacGetGeneralAttributes(Miniport);
    PUCHAR currentMac = nullptr;
    USHORT length = 0;

    if (!attrs)
        return FALSE;

    length = *(PUSHORT)((PUCHAR)attrs + g_NdisLayout.AttrCurrentMacLengthOffset);
    currentMac = (PUCHAR)attrs + g_NdisLayout.AttrCurrentMacAddressOffset;

    if (length < 3)
        length = (USHORT)MAC_LENGTH;

    return !MacIsVirtualOui(currentMac, length);
}

static BOOLEAN MacIsUserModeOidQuery(void)
{
    return ExGetPreviousMode() == UserMode;
}

static VOID MacWriteBytes(PUCHAR Dest, ULONG DestMax, PCUCHAR Source, ULONG SourceLen)
{
    ULONG copyLen = min(DestMax, SourceLen);
    if (!Dest || copyLen == 0)
        return;

    RtlCopyMemory(Dest, Source, copyLen);
}

static VOID MacPatchAttributeBlock(PVOID Attrs, ULONG AdapterIndex)
{
    UCHAR spoofed[MAC_LENGTH] = {};
    USHORT currentLen = 0;
    USHORT permLen = 0;

    if (!Attrs)
        return;

    currentLen = *(PUSHORT)((PUCHAR)Attrs + g_NdisLayout.AttrCurrentMacLengthOffset);
    permLen = *(PUSHORT)((PUCHAR)Attrs + g_NdisLayout.AttrPermanentMacLengthOffset);

    if (currentLen == 0 || currentLen > MAC_LENGTH)
        currentLen = (USHORT)MAC_LENGTH;
    if (permLen == 0 || permLen > MAC_LENGTH)
        permLen = currentLen;

    SeedGetMacAddress(
        AdapterIndex,
        spoofed,
        MAC_LENGTH,
        (PUCHAR)Attrs + g_NdisLayout.AttrCurrentMacAddressOffset);

    MacWriteBytes(
        (PUCHAR)Attrs + g_NdisLayout.AttrCurrentMacAddressOffset,
        currentLen,
        spoofed,
        currentLen);
    MacWriteBytes(
        (PUCHAR)Attrs + g_NdisLayout.AttrPermanentMacAddressOffset,
        permLen,
        spoofed,
        permLen);

    *(PUSHORT)((PUCHAR)Attrs + g_NdisLayout.AttrCurrentMacLengthOffset) = currentLen;
    *(PUSHORT)((PUCHAR)Attrs + g_NdisLayout.AttrPermanentMacLengthOffset) = permLen;
}

static VOID MacPatchIfBlock(PVOID IfBlock, ULONG AdapterIndex)
{
    UCHAR spoofed[MAC_LENGTH] = {};
    USHORT length = 0;

    if (!IfBlock)
        return;

    length = *(PUSHORT)((PUCHAR)IfBlock + g_NdisLayout.IfPhysAddressLengthOffset);
    if (length == 0 || length > MAC_LENGTH)
        length = (USHORT)MAC_LENGTH;

    SeedGetMacAddress(
        AdapterIndex,
        spoofed,
        MAC_LENGTH,
        (PUCHAR)IfBlock + g_NdisLayout.IfPhysAddressOffset);

    *(PUSHORT)((PUCHAR)IfBlock + g_NdisLayout.IfPhysAddressLengthOffset) = length;
    MacWriteBytes(
        (PUCHAR)IfBlock + g_NdisLayout.IfPhysAddressOffset,
        length,
        spoofed,
        length);
}

static VOID MacPatchMiniport(PVOID Miniport, ULONG AdapterIndex)
{
    PVOID attrs = MacGetGeneralAttributes(Miniport);
    PVOID ifBlock = MacGetIfBlockFromMiniport(Miniport);

    if (attrs)
        MacPatchAttributeBlock(attrs, AdapterIndex);
    if (ifBlock)
        MacPatchIfBlock(ifBlock, AdapterIndex);
}

static VOID MacRefreshMiniportCache(PVOID Miniport)
{
    ULONG adapterIndex = 0;

    if (!Miniport || !MacShouldSpoofMiniport(Miniport))
        return;

    adapterIndex = MacGetStableAdapterIndex(Miniport);
    MacPatchMiniport(Miniport, adapterIndex);
}

static LONG MacFindSpoofedAdapterIndex(PVOID IfBlock)
{
    PVOID miniport = nullptr;
    PVOID attrs = nullptr;
    PVOID filterIf = nullptr;

    if (!IfBlock)
        return -1;

    for (ULONG i = 0; i < g_SpoofedAdapterCount; ++i) {
        miniport = g_SpoofedMiniports[i];
        if (!miniport)
            continue;

        attrs = MacGetGeneralAttributes(miniport);
        if (attrs == IfBlock)
            return (LONG)i;

        filterIf = MacGetIfBlockFromMiniport(miniport);
        if (filterIf == IfBlock)
            return (LONG)i;
    }

    return -1;
}

static VOID MacSpoofOidBuffer(PVOID Miniport, ULONG Oid, PVOID Buffer, ULONG Length)
{
    UCHAR spoofed[MAC_LENGTH] = {};
    ULONG adapterIndex = 0;
    ULONG copyLen = 0;

    if (!Buffer || Length == 0)
        return;

    if (Oid != OID_802_3_PERMANENT_ADDRESS && Oid != OID_802_3_CURRENT_ADDRESS)
        return;

    adapterIndex = MacGetStableAdapterIndex(Miniport);
    copyLen = min(Length, MAC_LENGTH);

    SeedGetMacAddress(adapterIndex, spoofed, MAC_LENGTH, (PUCHAR)Buffer);
    MacWriteBytes((PUCHAR)Buffer, Length, spoofed, copyLen);
}

static VOID MacPatchAllMiniports(void)
{
    PVOID current = nullptr;
    ULONG index = 0;

    if (!g_NdisMiniportListHead)
        return;

    if (!MacIsReadable(g_NdisMiniportListHead, sizeof(PVOID)))
        return;

    g_SpoofedAdapterCount = 0;
    RtlZeroMemory(g_SpoofedMiniports, sizeof(g_SpoofedMiniports));
    RtlZeroMemory(g_SpoofedIfIndex, sizeof(g_SpoofedIfIndex));

    current = *(PVOID*)g_NdisMiniportListHead;
    while (current && index < MAX_MAC_ADAPTERS) {
        if (!MacIsKernelPointer(current) || MacIsInsideNdisImage(current)) {
            LOG("[SpooferDriver] MAC walk: bad miniport ptr %p at index %u, aborting", current, index);
            break;
        }

        if (!MacIsReadable((PUCHAR)current + g_NdisLayout.MiniportNextGlobalOffset, sizeof(PVOID))) {
            LOG("[SpooferDriver] MAC walk: unreadable miniport %p, aborting", current);
            break;
        }

        if (MacShouldSpoofMiniport(current)) {
            MacPatchMiniport(current, index);
            LOG("[SpooferDriver] MAC cache patched miniport %p index %u ifIndex %u",
                current, index, MacGetMiniportIfIndex(current));

            if (g_SpoofedAdapterCount < MAX_MAC_ADAPTERS) {
                g_SpoofedMiniports[g_SpoofedAdapterCount] = current;
                g_SpoofedIfIndex[g_SpoofedAdapterCount] = MacGetMiniportIfIndex(current);
                ++g_SpoofedAdapterCount;
            }
        }

        current = *(PVOID*)((PUCHAR)current + g_NdisLayout.MiniportNextGlobalOffset);
        ++index;
    }

    InterlockedExchange(&g_MacAdapterCount, (LONG)index);
    LOG("[SpooferDriver] MAC cache patched for %u physical adapter(s)",
        g_SpoofedAdapterCount);
}

static UCHAR __fastcall MacHookNdisIfUpdateCurrentMac(PVOID IfBlock, PVOID PhysAddr)
{
    UCHAR result = FALSE;
    LONG adapterIndex = -1;
    PVOID miniport = nullptr;

    if (g_OrigNdisIfUpdateMac)
        result = g_OrigNdisIfUpdateMac(IfBlock, PhysAddr);

    adapterIndex = MacFindSpoofedAdapterIndex(IfBlock);
    if (adapterIndex < 0)
        miniport = MacFindMiniportForIfBlock(IfBlock);
    else
        miniport = g_SpoofedMiniports[adapterIndex];

    if (adapterIndex < 0 && miniport)
        adapterIndex = (LONG)MacGetStableAdapterIndex(miniport);

    if (adapterIndex >= 0) {
        if (!miniport)
            miniport = MacFindMiniportForIfBlock(IfBlock);
        if (miniport)
            g_SpoofedMiniports[adapterIndex] = miniport;
        if (IfBlock)
            MacPatchIfBlock(IfBlock, (ULONG)adapterIndex);
        if (miniport)
            MacPatchMiniport(miniport, (ULONG)adapterIndex);
    }

    return result;
}

static LONG __fastcall MacHookNdisGetMiniportInfo(
    PVOID Miniport,
    PVOID Attrs,
    int* OpStatus,
    UCHAR* PartialSuccess,
    int* ConfigStatus)
{
    LONG result = 0;

    if (g_OrigNdisGetMiniportInfo)
        result = g_OrigNdisGetMiniportInfo(Miniport, Attrs, OpStatus, PartialSuccess, ConfigStatus);

    MacRefreshMiniportCache(Miniport);
    return result;
}

static UCHAR __fastcall MacHookNdisOidPreEthAddress(PVOID Tracker)
{
    PVOID miniport = nullptr;
    PVOID oidRequest = nullptr;
    PVOID attrs = nullptr;
    PVOID buffer = nullptr;
    PVOID macSource = nullptr;
    ULONG oid = 0;
    ULONG bufferLength = 0;
    USHORT macLength = 0;

    if (!Tracker)
        return FALSE;

    oidRequest = *(PVOID*)((PUCHAR)Tracker + g_NdisLayout.TrackerOidRequestOffset);
    miniport = *(PVOID*)Tracker;
    if (!oidRequest)
        return FALSE;

    if ((*(PULONG)((PUCHAR)oidRequest + 4) & 0xFFFFFFFDu) != 0) {
        *(NTSTATUS*)((PUCHAR)Tracker + g_NdisLayout.TrackerStatusOffset) = STATUS_INVALID_PARAMETER;
        return TRUE;
    }

    if (!miniport)
        return FALSE;

    oid = *(PULONG)((PUCHAR)oidRequest + g_NdisLayout.OidRequestOidOffset);
    buffer = *(PVOID*)((PUCHAR)oidRequest + g_NdisLayout.OidRequestBufferOffset);
    bufferLength = *(PULONG)((PUCHAR)oidRequest + g_NdisLayout.OidRequestBufferLengthOffset);

    attrs = MacGetGeneralAttributes(miniport);
    if (!attrs)
        return FALSE;

    if (oid == OID_802_3_PERMANENT_ADDRESS) {
        macLength = *(PUSHORT)((PUCHAR)attrs + g_NdisLayout.AttrPermanentMacLengthOffset);
        macSource = (PUCHAR)attrs + g_NdisLayout.AttrPermanentMacAddressOffset;
    } else {
        macLength = *(PUSHORT)((PUCHAR)attrs + g_NdisLayout.AttrCurrentMacLengthOffset);
        macSource = (PUCHAR)attrs + g_NdisLayout.AttrCurrentMacAddressOffset;
    }

    if (macLength == 0 || macLength > MAC_LENGTH)
        macLength = (USHORT)MAC_LENGTH;

    *(NTSTATUS*)((PUCHAR)Tracker + g_NdisLayout.TrackerStatusOffset) = STATUS_SUCCESS;

    if (bufferLength < macLength) {
        *(NTSTATUS*)((PUCHAR)Tracker + g_NdisLayout.TrackerStatusOffset) = STATUS_BUFFER_TOO_SMALL;
        *(PULONG)((PUCHAR)oidRequest + g_NdisLayout.OidRequestBytesWrittenOffset) = macLength;
        return TRUE;
    }

    if (!buffer || !macSource)
        return FALSE;

    RtlCopyMemory(buffer, macSource, macLength);
    *(PULONG)((PUCHAR)oidRequest + g_NdisLayout.OidRequestBytesWrittenOffset) = macLength;

    if (MacShouldSpoofMiniport(miniport) && MacIsUserModeOidQuery())
        MacSpoofOidBuffer(miniport, oid, buffer, macLength);

    return TRUE;
}

static NTSTATUS MacInstallIfUpdateHook(void)
{
    PVOID ifUpdate = nullptr;
    ULONG passthroughBytes = NDIS_IF_UPDATE_PASSTHROUGH_BYTES;
    NTSTATUS status = STATUS_SUCCESS;

    ifUpdate = NdisGetRvaAddress(NDIS_RVA_IF_UPDATE_CURRENT_MAC);
    if (!ifUpdate)
        return STATUS_NOT_FOUND;

    g_IfUpdatePassthrough = SpooferAllocateExecutable(
        passthroughBytes + NDIS_IF_UPDATE_HOOK_BYTES);
    if (!g_IfUpdatePassthrough)
        return STATUS_INSUFFICIENT_RESOURCES;

    RtlCopyMemory(g_IfUpdatePassthrough, ifUpdate, passthroughBytes);
    {
        UCHAR jump[NDIS_IF_UPDATE_HOOK_BYTES] = {};
        jump[0] = 0xFF;
        jump[1] = 0x25;
        *(PULONG)(jump + 2) = 0;
        *(PVOID*)(jump + 6) = (PUCHAR)ifUpdate + passthroughBytes;
        RtlCopyMemory((PUCHAR)g_IfUpdatePassthrough + passthroughBytes, jump, sizeof(jump));
    }
    g_OrigNdisIfUpdateMac = (FN_NDIS_IF_UPDATE_CURRENT_MAC)g_IfUpdatePassthrough;

    status = InlineHookInstall(
        &g_NdisIfUpdateMacHook,
        ifUpdate,
        (PVOID)MacHookNdisIfUpdateCurrentMac,
        NDIS_IF_UPDATE_HOOK_BYTES);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(g_IfUpdatePassthrough, SPOOFER_POOL_TAG);
        g_IfUpdatePassthrough = nullptr;
        g_OrigNdisIfUpdateMac = nullptr;
    }

    return status;
}

static NTSTATUS MacInstallGetMiniportInfoHook(void)
{
    PVOID getMiniportInfo = nullptr;
    ULONG passthroughBytes = NDIS_GET_MINIPORT_INFO_PASSTHROUGH_BYTES;
    NTSTATUS status = STATUS_SUCCESS;

    getMiniportInfo = NdisGetRvaAddress(NDIS_RVA_GET_MINIPORT_INFO);
    if (!getMiniportInfo)
        return STATUS_NOT_FOUND;

    g_GetMiniportInfoPassthrough = SpooferAllocateExecutable(
        passthroughBytes + NDIS_GET_MINIPORT_INFO_HOOK_BYTES);
    if (!g_GetMiniportInfoPassthrough)
        return STATUS_INSUFFICIENT_RESOURCES;

    RtlCopyMemory(g_GetMiniportInfoPassthrough, getMiniportInfo, passthroughBytes);
    {
        UCHAR jump[NDIS_GET_MINIPORT_INFO_HOOK_BYTES] = {};
        jump[0] = 0xFF;
        jump[1] = 0x25;
        *(PULONG)(jump + 2) = 0;
        *(PVOID*)(jump + 6) = (PUCHAR)getMiniportInfo + passthroughBytes;
        RtlCopyMemory(
            (PUCHAR)g_GetMiniportInfoPassthrough + passthroughBytes,
            jump,
            sizeof(jump));
    }
    g_OrigNdisGetMiniportInfo = (FN_NDIS_GET_MINIPORT_INFO)g_GetMiniportInfoPassthrough;

    status = InlineHookInstall(
        &g_NdisGetMiniportInfoHook,
        getMiniportInfo,
        (PVOID)MacHookNdisGetMiniportInfo,
        NDIS_GET_MINIPORT_INFO_HOOK_BYTES);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(g_GetMiniportInfoPassthrough, SPOOFER_POOL_TAG);
        g_GetMiniportInfoPassthrough = nullptr;
        g_OrigNdisGetMiniportInfo = nullptr;
    }

    return status;
}

static NTSTATUS MacInstallOidPreEthHook(void)
{
    PVOID oidPreEth = nullptr;

    oidPreEth = NdisGetRvaAddress(NDIS_RVA_OID_PRE_ETH_ADDRESS);
    if (!oidPreEth)
        return STATUS_NOT_FOUND;

    // Handler reimplements ndisOidPreEthAddress in C (no pool trampoline execute).
    return InlineHookInstall(
        &g_NdisOidPreEthHook,
        oidPreEth,
        (PVOID)MacHookNdisOidPreEthAddress,
        NDIS_OID_PRE_ETH_HOOK_BYTES);
}

NTSTATUS MacSpoofInitialize(void)
{
    NTSTATUS status = STATUS_SUCCESS;

    NdisGetHardcodedLayout(&g_NdisLayout);
    if (!NdisResolveGlobalsHardcoded(&g_NdisMiniportListHead, &g_NdisMiniportListLock)) {
        LOG("[SpooferDriver] WARNING: NDIS global resolution failed");
        return STATUS_NOT_FOUND;
    }

    MacPatchAllMiniports();

    status = MacInstallIfUpdateHook();
    if (!NT_SUCCESS(status)) {
        LOG("[SpooferDriver] WARNING: ndisIfUpdateCurrentMacAddress hook failed: 0x%08X", status);
        return status;
    }

    status = MacInstallGetMiniportInfoHook();
    if (!NT_SUCCESS(status)) {
        LOG("[SpooferDriver] WARNING: ndisGetMiniportInfo hook failed: 0x%08X", status);
        MacSpoofRemove();
        return status;
    }

    status = MacInstallOidPreEthHook();
    if (!NT_SUCCESS(status)) {
        LOG("[SpooferDriver] WARNING: ndisOidPreEthAddress hook failed: 0x%08X", status);
        MacSpoofRemove();
        return status;
    }

    LOG("[SpooferDriver] MAC spoof active (cache + getMiniportInfo + post-IF + user OID)");

    for (ULONG i = 0; i < g_SpoofedAdapterCount; ++i)
        MacRefreshMiniportCache(g_SpoofedMiniports[i]);

    return STATUS_SUCCESS;
}

void MacSpoofRemove(void)
{
    InlineHookRemove(&g_NdisOidPreEthHook);
    InlineHookRemove(&g_NdisGetMiniportInfoHook);
    InlineHookRemove(&g_NdisIfUpdateMacHook);

    if (g_GetMiniportInfoPassthrough) {
        ExFreePoolWithTag(g_GetMiniportInfoPassthrough, SPOOFER_POOL_TAG);
        g_GetMiniportInfoPassthrough = nullptr;
    }
    g_OrigNdisGetMiniportInfo = nullptr;

    if (g_IfUpdatePassthrough) {
        ExFreePoolWithTag(g_IfUpdatePassthrough, SPOOFER_POOL_TAG);
        g_IfUpdatePassthrough = nullptr;
    }
    g_OrigNdisIfUpdateMac = nullptr;
    g_SpoofedAdapterCount = 0;
}
