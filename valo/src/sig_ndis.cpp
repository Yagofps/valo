#include "sig_ndis.h"
#include "ndis_offsets.h"

BOOLEAN SigGetNdisModule(PVOID* ImageBase, PULONG ImageSize)
{
    if (!ImageBase || !ImageSize)
        return FALSE;

    *ImageBase = nullptr;
    *ImageSize = 0;

    UNICODE_STRING name = {};
    RtlInitUnicodeString(&name, L"\\Driver\\NDIS");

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
        return FALSE;

    *ImageBase = driverObject->DriverStart;
    *ImageSize = driverObject->DriverSize;
    ObDereferenceObject(driverObject);
    return TRUE;
}

PVOID NdisGetRvaAddress(ULONG Rva)
{
    PVOID imageBase = nullptr;
    ULONG imageSize = 0;

    if (!SigGetNdisModule(&imageBase, &imageSize) || Rva >= imageSize)
        return nullptr;

    return (PUCHAR)imageBase + Rva;
}

BOOLEAN NdisResolveGlobalsHardcoded(PVOID* MiniportListHead, PVOID* MiniportListLock)
{
    if (!MiniportListHead || !MiniportListLock)
        return FALSE;

    *MiniportListHead = NdisGetRvaAddress(NDIS_RVA_MINIPORT_LIST);
    *MiniportListLock = NdisGetRvaAddress(NDIS_RVA_MINIPORT_LIST_LOCK);

    return *MiniportListHead != nullptr && *MiniportListLock != nullptr;
}

VOID NdisGetHardcodedLayout(PNDIS_LAYOUT Layout)
{
    if (!Layout)
        return;

    RtlZeroMemory(Layout, sizeof(*Layout));

    Layout->MiniportGeneralAttributesOffset = NDIS_MINIPORT_GENERAL_ATTRIBUTES_OFF;
    Layout->MiniportNextGlobalOffset = NDIS_MINIPORT_NEXT_GLOBAL_OFF;
    Layout->MiniportHighestFilterOffset = NDIS_MINIPORT_HIGHEST_FILTER_OFF;
    Layout->FilterIfBlockOffset = NDIS_FILTER_IF_BLOCK_OFF;
    Layout->MiniportIfIndexOffset = NDIS_MINIPORT_IF_INDEX_OFF;

    Layout->AttrCurrentMacLengthOffset = NDIS_ATTR_CURRENT_MAC_LENGTH_OFF;
    Layout->AttrCurrentMacAddressOffset = NDIS_ATTR_CURRENT_MAC_ADDRESS_OFF;
    Layout->AttrPermanentMacLengthOffset = NDIS_ATTR_PERMANENT_MAC_LENGTH_OFF;
    Layout->AttrPermanentMacAddressOffset = NDIS_ATTR_PERMANENT_MAC_ADDRESS_OFF;

    Layout->IfPhysAddressLengthOffset = NDIS_IF_PHYS_ADDRESS_LENGTH_OFF;
    Layout->IfPhysAddressOffset = NDIS_IF_PHYS_ADDRESS_OFF;

    Layout->TrackerOidRequestOffset = NDIS_TRACKER_OID_REQUEST_OFF;
    Layout->TrackerStatusOffset = NDIS_TRACKER_STATUS_OFF;
    Layout->OidRequestOidOffset = NDIS_OID_REQUEST_OID_OFF;
    Layout->OidRequestBufferOffset = NDIS_OID_REQUEST_BUFFER_OFF;
    Layout->OidRequestBufferLengthOffset = NDIS_OID_REQUEST_BUFFER_LENGTH_OFF;
    Layout->OidRequestBytesWrittenOffset = NDIS_OID_REQUEST_BYTES_WRITTEN_OFF;

    Layout->IfUpdateStackInitBytes = NDIS_IF_UPDATE_STACK_INIT_BYTES;
}

BOOLEAN SigValidateNdisModule(void)
{
    PVOID imageBase = nullptr;
    ULONG imageSize = 0;
    PVOID miniportList = nullptr;
    PVOID listLock = nullptr;
    NDIS_LAYOUT layout = {};

    SigGetNdisModule(&imageBase, &imageSize);
    NdisResolveGlobalsHardcoded(&miniportList, &listLock);
    NdisGetHardcodedLayout(&layout);

    LOG("[SpooferDriver] SigValidate: ndis base=%p size=0x%X", imageBase, imageSize);
    LOG("[SpooferDriver] SigValidate: MiniportList=%p ListLock=%p", miniportList, listLock);
    LOG("[SpooferDriver] SigValidate: GAoff=0x%X CurMac=0x%X PermMac=0x%X NextGlobal=0x%X",
        layout.MiniportGeneralAttributesOffset,
        layout.AttrCurrentMacAddressOffset,
        layout.AttrPermanentMacAddressOffset,
        layout.MiniportNextGlobalOffset);

    return imageBase && miniportList && listLock;
}
