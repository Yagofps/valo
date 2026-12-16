#include "disk_spoof.h"
#include "hooks.h"
#include "seed.h"
#include "globals.h"

static const char* DiskPropertyName(STORAGE_PROPERTY_ID PropertyId)
{
    switch (PropertyId) {
    case StorageDeviceProperty: return "StorageDeviceProperty";
    case StorageAdapterProperty: return "StorageAdapterProperty";
    case StorageDeviceIdProperty: return "StorageDeviceIdProperty";
    case StorageDeviceUniqueIdProperty: return "StorageDeviceUniqueIdProperty";
    case StorageAdapterProtocolSpecificProperty: return "StorageAdapterProtocolSpecific";
    case StorageDeviceProtocolSpecificProperty: return "StorageDeviceProtocolSpecific";
    case StorageAdapterSerialNumberProperty: return "StorageAdapterSerialNumber";
    default: return "UnknownProperty";
    }
}

static const char* DiskIoctlName(ULONG IoControlCode)
{
    switch (IoControlCode) {
    case IOCTL_STORAGE_QUERY_PROPERTY: return "STORAGE_QUERY_PROPERTY";
    case SMART_RCV_DRIVE_DATA: return "SMART_RCV_DRIVE_DATA";
    case IOCTL_DISK_SMART_SEND_DRIVE_COMMAND: return "SMART_SND_DRIVE_COMMAND";
    case IOCTL_ATA_PASS_THROUGH: return "ATA_PASS_THROUGH";
    case IOCTL_ATA_PASS_THROUGH_DIRECT: return "ATA_PASS_THROUGH_DIRECT";
    case IOCTL_STORAGE_PROTOCOL_COMMAND: return "STORAGE_PROTOCOL_COMMAND";
    case IOCTL_STORAGE_GET_MEDIA_SERIAL_NUMBER: return "STORAGE_GET_MEDIA_SERIAL";
    case IOCTL_STORAGE_PREDICT_FAILURE: return "STORAGE_PREDICT_FAILURE";
    default: return "UNKNOWN";
    }
}

static NTSTATUS DiskSpoofInvokeOldCompletion(PDEVICE_OBJECT Device, PIRP Irp, PVOID Context)
{
    PIOC_REQUEST request = (PIOC_REQUEST)Context;
    NTSTATUS status = STATUS_SUCCESS;

    if (Irp->StackCount > 1 && request && request->OldRoutine)
        status = request->OldRoutine(Device, Irp, request->OldContext);

    if (request)
        ExFreePoolWithTag(request, SPOOFER_POOL_TAG);

    return status;
}

static void DiskSpoofFillBinary(ULONG DiskIndex, ULONG SubSeed, PUCHAR Dest, ULONG Length)
{
    ULONG64 state = 0;
    for (ULONG i = 0; i < SEED_LENGTH; ++i)
        state = (state << 8) | (UCHAR)g_Seed[i];
    state ^= ((ULONG64)DiskIndex + 1) * 0x9E3779B97F4A7C15ULL;
    state ^= ((ULONG64)SubSeed + 1) * 0xD6E8FEB86659FD93ULL;

    for (ULONG i = 0; i < Length; ++i) {
        state ^= state >> 30;
        state *= 0xBF58476D1CE4E5B9ULL;
        state ^= state >> 27;
        state *= 0x94D049BB133111EBULL;
        state ^= state >> 31;
        Dest[i] = (UCHAR)(state & 0xFF);
    }
}

static void DiskSpoofSwapAtaString(PUCHAR Dest, ULONG DestOffset, ULONG MaxLen, PCHAR Spoofed)
{
    if (!Dest || !Spoofed || MaxLen == 0)
        return;

    ULONG len = (ULONG)strlen(Spoofed);
    if (len > MaxLen)
        len = MaxLen;

    for (ULONG i = 0; i < len; i += 2) {
        UCHAR a = (UCHAR)Spoofed[i];
        UCHAR b = (i + 1 < len) ? (UCHAR)Spoofed[i + 1] : ' ';
        Dest[DestOffset + i] = b;
        if (i + 1 < MaxLen)
            Dest[DestOffset + i + 1] = a;
    }

    for (ULONG i = len; i < MaxLen; i += 2) {
        Dest[DestOffset + i] = ' ';
        if (i + 1 < MaxLen)
            Dest[DestOffset + i + 1] = ' ';
    }
}

static ULONG DiskSpoofDecodeAtaSerial(PUCHAR Dest, ULONG DestOffset, ULONG MaxLen, PCHAR Out, ULONG OutSize)
{
    ULONG outIdx = 0;

    if (!Dest || !Out || OutSize == 0)
        return 0;

    for (ULONG i = 0; i < MaxLen && outIdx + 1 < OutSize; i += 2) {
        UCHAR hi = Dest[DestOffset + i];
        UCHAR lo = Dest[DestOffset + i + 1];

        if (lo != ' ')
            Out[outIdx++] = (CHAR)lo;
        if (hi != ' ' && outIdx + 1 < OutSize)
            Out[outIdx++] = (CHAR)hi;
    }

    Out[outIdx] = '\0';
    return outIdx;
}

static void DiskSpoofReplaceSerialField(PCHAR Field, ULONG MaxLen, ULONG DiskIndex)
{
    if (!Field || MaxLen <= 1)
        return;

    ULONG origLen = 0;
    for (ULONG i = 0; i < MaxLen; ++i) {
        if (Field[i] == '\0')
            break;
        if (Field[i] != ' ')
            origLen = i + 1;
    }
    if (origLen == 0)
        origLen = min(20UL, MaxLen - 1);

    CHAR serial[64] = {};
    SeedGetDiskSerialMatched(DiskIndex, Field, origLen, serial, sizeof(serial));

    ULONG copyLen = min((ULONG)strlen(serial), origLen);
    copyLen = min(copyLen, MaxLen - 1);
    RtlCopyMemory(Field, serial, copyLen);
}

void DiskSpoofAtaIdentify(PUCHAR IdentifyData, ULONG DiskIndex)
{
    if (!IdentifyData)
        return;

    CHAR original[32] = {};
    DiskSpoofDecodeAtaSerial(IdentifyData, 20, 20, original, sizeof(original));

    ULONG origChars = (ULONG)strlen(original);
    if (origChars == 0)
        origChars = 20;

    CHAR serial[32] = {};
    SeedGetDiskSerialMatched(DiskIndex, original, origChars, serial, sizeof(serial));

    // ATA IDENTIFY: only serial (words 10-19). Preserve firmware + model.
    DiskSpoofSwapAtaString(IdentifyData, 20, 20, serial);
}

void DiskSpoofSmartBuffer(PVOID Buffer, ULONG BufferLength, ULONG DiskIndex)
{
    if (!Buffer || BufferLength < sizeof(SENDCMDOUTPARAMS))
        return;

    PSENDCMDOUTPARAMS outParams = (PSENDCMDOUTPARAMS)Buffer;
    ULONG identifyOffset = FIELD_OFFSET(SENDCMDOUTPARAMS, bBuffer);

    if (BufferLength >= identifyOffset + 512)
        DiskSpoofAtaIdentify(outParams->bBuffer, DiskIndex);

    if (BufferLength >= 516) {
        PUCHAR raw = (PUCHAR)Buffer;
        if (*(PULONG)raw == 512)
            DiskSpoofAtaIdentify(raw + sizeof(ULONG), DiskIndex);
    }
}

void DiskSpoofWmiBuffer(PVOID Buffer, ULONG BufferLength, ULONG DiskIndex)
{
    if (!Buffer || BufferLength < 512)
        return;

    DiskSpoofSmartBuffer(Buffer, BufferLength, DiskIndex);

    if (BufferLength >= 516) {
        PUCHAR raw = (PUCHAR)Buffer;
        DiskSpoofAtaIdentify(raw + sizeof(ULONG), DiskIndex);
    }

    if (BufferLength >= 512)
        DiskSpoofAtaIdentify((PUCHAR)Buffer, DiskIndex);
}

static void DiskSpoofStorageDeviceId(PSTORAGE_DEVICE_ID_DESCRIPTOR IdDesc, ULONG BufferLength, ULONG DiskIndex)
{
    if (!IdDesc || BufferLength < sizeof(STORAGE_DEVICE_ID_DESCRIPTOR))
        return;

    if (IdDesc->NumberOfIdentifiers == 0)
        return;

    PUCHAR cursor = IdDesc->Identifiers;
    PUCHAR end = (PUCHAR)IdDesc + min(BufferLength, IdDesc->Size);

    for (ULONG i = 0; i < IdDesc->NumberOfIdentifiers && cursor < end; ++i) {
        PSTORAGE_IDENTIFIER id = (PSTORAGE_IDENTIFIER)cursor;
        if (cursor + FIELD_OFFSET(STORAGE_IDENTIFIER, Identifier) > end)
            break;
        if (id->IdentifierSize == 0)
            break;

        PUCHAR idData = id->Identifier;
        ULONG idLen = id->IdentifierSize;
        if (cursor + FIELD_OFFSET(STORAGE_IDENTIFIER, Identifier) + idLen > end)
            break;

        switch (id->Type) {
        case StorageIdTypeEUI64:
        case StorageIdTypeFCPHName:
        case StorageIdTypeMD5LogicalUnitIdentifier:
        case StorageIdTypeVendorSpecific:
            DiskSpoofFillBinary(DiskIndex, 10 + i, idData, idLen);
            break;
        case StorageIdTypeVendorId:
        case StorageIdTypeScsiNameString:
        default:
            break;
        }

        if (id->NextOffset == 0)
            break;
        cursor += id->NextOffset;
    }
}

void DiskSpoofStorageDescriptor(PSTORAGE_DEVICE_DESCRIPTOR Desc, ULONG BufferLength, ULONG DiskIndex)
{
    if (!Desc || BufferLength < sizeof(STORAGE_DEVICE_DESCRIPTOR))
        return;

    if (Desc->SerialNumberOffset == 0 || Desc->SerialNumberOffset >= BufferLength)
        return;

    DiskSpoofReplaceSerialField(
        (PCHAR)Desc + Desc->SerialNumberOffset,
        BufferLength - Desc->SerialNumberOffset,
        DiskIndex);
}

static void DiskSpoofStorageUniqueId(PSTORAGE_DEVICE_UNIQUE_IDENTIFIER UniqueId, ULONG BufferLength, ULONG DiskIndex)
{
    if (!UniqueId || BufferLength < sizeof(STORAGE_DEVICE_UNIQUE_IDENTIFIER))
        return;

    if (UniqueId->StorageDeviceIdOffset != 0 && UniqueId->StorageDeviceIdOffset < BufferLength) {
        DiskSpoofStorageDeviceId(
            (PSTORAGE_DEVICE_ID_DESCRIPTOR)((PUCHAR)UniqueId + UniqueId->StorageDeviceIdOffset),
            BufferLength - UniqueId->StorageDeviceIdOffset,
            DiskIndex);
    }

    if (UniqueId->StorageDeviceOffset != 0 && UniqueId->StorageDeviceOffset < BufferLength) {
        DiskSpoofStorageDescriptor(
            (PSTORAGE_DEVICE_DESCRIPTOR)((PUCHAR)UniqueId + UniqueId->StorageDeviceOffset),
            BufferLength - UniqueId->StorageDeviceOffset,
            DiskIndex);
    }
}

static void DiskSpoofProtocolDescriptor(PSTORAGE_PROTOCOL_DATA_DESCRIPTOR Proto, ULONG BufferLength, ULONG DiskIndex)
{
    if (!Proto || BufferLength < sizeof(STORAGE_PROTOCOL_DATA_DESCRIPTOR))
        return;

    ULONG dataOffset = Proto->ProtocolSpecificData.ProtocolDataOffset;
    ULONG dataLen = Proto->ProtocolSpecificData.ProtocolDataLength;

    if (dataOffset == 0 || dataLen == 0 || dataOffset + dataLen > BufferLength)
        return;

    PUCHAR data = (PUCHAR)Proto + dataOffset;

    if (Proto->ProtocolSpecificData.ProtocolType == ProtocolTypeNvme &&
        Proto->ProtocolSpecificData.DataType == NVMeDataTypeIdentify) {
        if (dataLen >= 24) {
            CHAR original[32] = {};
            ULONG fieldLen = min(20UL, dataLen - 4);

            RtlCopyMemory(original, data + 4, fieldLen);
            original[fieldLen] = '\0';

            CHAR serial[32] = {};
            SeedGetDiskSerialMatched(DiskIndex, original, fieldLen, serial, sizeof(serial));

            ULONG writeLen = min((ULONG)strlen(serial), fieldLen);
            RtlCopyMemory(data + 4, serial, writeLen);
            for (ULONG i = writeLen; i < fieldLen; ++i)
                data[4 + i] = ' ';
        }
    } else if (dataLen >= 512) {
        DiskSpoofAtaIdentify(data, DiskIndex);
    }
}

void DiskSpoofStorageQueryBuffer(PVOID Buffer, ULONG BufferLength, STORAGE_PROPERTY_ID PropertyId, ULONG DiskIndex)
{
    if (!Buffer || BufferLength < sizeof(ULONG))
        return;

    switch (PropertyId) {
    case StorageDeviceProperty:
    case StorageAdapterProperty:
        DiskSpoofStorageDescriptor((PSTORAGE_DEVICE_DESCRIPTOR)Buffer, BufferLength, DiskIndex);
        break;
    case StorageDeviceIdProperty:
        DiskSpoofStorageDeviceId((PSTORAGE_DEVICE_ID_DESCRIPTOR)Buffer, BufferLength, DiskIndex);
        break;
    case StorageDeviceUniqueIdProperty:
        DiskSpoofStorageUniqueId((PSTORAGE_DEVICE_UNIQUE_IDENTIFIER)Buffer, BufferLength, DiskIndex);
        break;
    case StorageAdapterProtocolSpecificProperty:
    case StorageDeviceProtocolSpecificProperty:
        DiskSpoofProtocolDescriptor((PSTORAGE_PROTOCOL_DATA_DESCRIPTOR)Buffer, BufferLength, DiskIndex);
        break;
    case StorageAdapterSerialNumberProperty: {
        PSTORAGE_ADAPTER_SERIAL_NUMBER adapterSerial = (PSTORAGE_ADAPTER_SERIAL_NUMBER)Buffer;
        if (BufferLength >= sizeof(STORAGE_ADAPTER_SERIAL_NUMBER)) {
            ULONG wideLen = 0;
            for (ULONG i = 0; i < RTL_NUMBER_OF(adapterSerial->SerialNumber); ++i) {
                if (adapterSerial->SerialNumber[i] == L'\0')
                    break;
                wideLen = i + 1;
            }

            CHAR original[64] = {};
            if (wideLen > 0) {
                UNICODE_STRING wide = {};
                ANSI_STRING ansi = {};
                wide.Buffer = adapterSerial->SerialNumber;
                wide.Length = (USHORT)(wideLen * sizeof(WCHAR));
                wide.MaximumLength = wide.Length;
                if (!NT_SUCCESS(RtlUnicodeStringToAnsiString(&ansi, &wide, TRUE)))
                    break;
                RtlStringCbCopyNA(original, sizeof(original), ansi.Buffer, ansi.Length);
                RtlFreeAnsiString(&ansi);
            }

            CHAR serial[64] = {};
            SeedGetDiskSerialMatched(DiskIndex, original, (ULONG)strlen(original), serial, sizeof(serial));

            ANSI_STRING ansi = {};
            UNICODE_STRING wide = {};
            WCHAR wideBuf[STORAGE_ADAPTER_SERIAL_NUMBER_V1_MAX_LENGTH] = {};
            RtlInitAnsiString(&ansi, serial);
            wide.Buffer = wideBuf;
            wide.MaximumLength = sizeof(wideBuf);
            if (NT_SUCCESS(RtlAnsiStringToUnicodeString(&wide, &ansi, FALSE))) {
                ULONG copyChars = wide.Length / sizeof(WCHAR);
                if (wideLen > 0)
                    copyChars = min(copyChars, wideLen);
                RtlZeroMemory(adapterSerial->SerialNumber, sizeof(adapterSerial->SerialNumber));
                RtlCopyMemory(adapterSerial->SerialNumber, wideBuf, copyChars * sizeof(WCHAR));
            }
        }
        break;
    }
    default:
        break;
    }
}

static void DiskSpoofMediaSerial(PSTORAGE_MEDIA_SERIAL_NUMBER_DATA MediaSerial, ULONG BufferLength, ULONG DiskIndex)
{
    if (!MediaSerial || BufferLength < sizeof(STORAGE_MEDIA_SERIAL_NUMBER_DATA))
        return;

    if (MediaSerial->SerialNumberLength == 0)
        return;

    ULONG offset = FIELD_OFFSET(STORAGE_MEDIA_SERIAL_NUMBER_DATA, SerialNumber);
    if (offset + MediaSerial->SerialNumberLength > BufferLength)
        return;

    CHAR serial[64] = {};
    SeedGetDiskSerialMatched(
        DiskIndex,
        (PCHAR)MediaSerial->SerialNumber,
        MediaSerial->SerialNumberLength,
        serial,
        sizeof(serial));
    ULONG len = min((ULONG)strlen(serial), (ULONG)MediaSerial->SerialNumberLength);
    RtlCopyMemory(MediaSerial->SerialNumber, serial, len);
}

static BOOLEAN DiskIsHwidStorageProperty(STORAGE_PROPERTY_ID PropertyId)
{
    switch (PropertyId) {
    case StorageDeviceProperty:
    case StorageAdapterProperty:
    case StorageDeviceIdProperty:
    case StorageDeviceUniqueIdProperty:
    case StorageAdapterProtocolSpecificProperty:
    case StorageDeviceProtocolSpecificProperty:
    case StorageAdapterSerialNumberProperty:
        return TRUE;
    default:
        return FALSE;
    }
}

static BOOLEAN DiskUsesSyncPostProcess(ULONG IoControlCode)
{
    switch (IoControlCode) {
    case SMART_RCV_DRIVE_DATA:
    case IOCTL_DISK_SMART_SEND_DRIVE_COMMAND:
    case IOCTL_STORAGE_PREDICT_FAILURE:
        return TRUE;
    default:
        return FALSE;
    }
}

static BOOLEAN DiskSpoofRequestBuffer(PIOC_REQUEST Request, const char* Via)
{
    if (!Request) {
        VLOGE("%s: null request", Via);
        return FALSE;
    }

    if (!Request->Buffer) {
        VLOGE("%s %s disk=%u: null buffer", Via, DiskIoctlName(Request->IoControlCode), Request->DiskIndex);
        return FALSE;
    }

    if (Request->BufferLength == 0) {
        VLOGE("%s %s disk=%u: zero buffer length", Via, DiskIoctlName(Request->IoControlCode), Request->DiskIndex);
        return FALSE;
    }

    switch (Request->IoControlCode) {
    case IOCTL_STORAGE_QUERY_PROPERTY: {
        if (Request->BufferLength < sizeof(STORAGE_DEVICE_DESCRIPTOR))
            return TRUE;

        if (Request->PropertyId == StorageDeviceProperty ||
            Request->PropertyId == StorageAdapterProperty) {
            PSTORAGE_DEVICE_DESCRIPTOR desc = (PSTORAGE_DEVICE_DESCRIPTOR)Request->Buffer;
            if (desc->SerialNumberOffset == 0 || desc->SerialNumberOffset >= Request->BufferLength)
                return TRUE;
        }

        DiskSpoofStorageQueryBuffer(Request->Buffer, Request->BufferLength, Request->PropertyId, Request->DiskIndex);
        VLOG("%s STORAGE_QUERY_PROPERTY disk=%u prop=%u(%s) len=%u -> spoofed serial only",
            Via, Request->DiskIndex, Request->PropertyId,
            DiskPropertyName(Request->PropertyId), Request->BufferLength);
        return TRUE;
    }

    case SMART_RCV_DRIVE_DATA:
    case IOCTL_DISK_SMART_SEND_DRIVE_COMMAND:
    case IOCTL_STORAGE_PREDICT_FAILURE:
        if (Request->BufferLength < sizeof(SENDCMDOUTPARAMS)) {
            VLOGE("%s %s disk=%u: buffer too small (%u, need %u)",
                Via, DiskIoctlName(Request->IoControlCode), Request->DiskIndex,
                Request->BufferLength, (ULONG)sizeof(SENDCMDOUTPARAMS));
            return FALSE;
        }
        DiskSpoofSmartBuffer(Request->Buffer, Request->BufferLength, Request->DiskIndex);
        VLOG("%s %s disk=%u len=%u -> spoofed serial only (IDENTIFY/SMART)",
            Via, DiskIoctlName(Request->IoControlCode), Request->DiskIndex, Request->BufferLength);
        return TRUE;

    case IOCTL_ATA_PASS_THROUGH:
    case IOCTL_ATA_PASS_THROUGH_DIRECT: {
        PATA_PASS_THROUGH_EX ata = (PATA_PASS_THROUGH_EX)Request->Buffer;
        if (!ata) {
            VLOGE("%s %s disk=%u: null ATA header", Via, DiskIoctlName(Request->IoControlCode), Request->DiskIndex);
            return FALSE;
        }
        if (!(ata->AtaFlags & ATA_FLAGS_DATA_IN)) {
            VLOGE("%s %s disk=%u: not DATA_IN (flags=0x%X)",
                Via, DiskIoctlName(Request->IoControlCode), Request->DiskIndex, ata->AtaFlags);
            return FALSE;
        }
        if (ata->DataTransferLength < 512) {
            VLOGE("%s %s disk=%u: data transfer too small (%u)",
                Via, DiskIoctlName(Request->IoControlCode), Request->DiskIndex, ata->DataTransferLength);
            return FALSE;
        }
        if (ata->CurrentTaskFile[6] != 0xEC) {
            VLOGE("%s %s disk=%u: not IDENTIFY cmd (0x%02X)",
                Via, DiskIoctlName(Request->IoControlCode), Request->DiskIndex, ata->CurrentTaskFile[6]);
            return FALSE;
        }
        if (ata->DataBufferOffset + ata->DataTransferLength > Request->BufferLength) {
            VLOGE("%s %s disk=%u: data offset out of range (off=%u len=%u buf=%u)",
                Via, DiskIoctlName(Request->IoControlCode), Request->DiskIndex,
                ata->DataBufferOffset, ata->DataTransferLength, Request->BufferLength);
            return FALSE;
        }
        DiskSpoofAtaIdentify((PUCHAR)ata + ata->DataBufferOffset, Request->DiskIndex);
        VLOG("%s %s disk=%u -> spoofed ATA serial only", Via, DiskIoctlName(Request->IoControlCode), Request->DiskIndex);
        return TRUE;
    }

    case IOCTL_STORAGE_PROTOCOL_COMMAND:
        if (Request->BufferLength < sizeof(STORAGE_PROTOCOL_DATA_DESCRIPTOR)) {
            VLOGE("%s STORAGE_PROTOCOL_COMMAND disk=%u: buffer too small (%u)",
                Via, Request->DiskIndex, Request->BufferLength);
            return FALSE;
        }
        DiskSpoofProtocolDescriptor((PSTORAGE_PROTOCOL_DATA_DESCRIPTOR)Request->Buffer, Request->BufferLength, Request->DiskIndex);
        VLOG("%s STORAGE_PROTOCOL_COMMAND disk=%u len=%u -> spoofed NVMe/ATA serial only",
            Via, Request->DiskIndex, Request->BufferLength);
        return TRUE;

    case IOCTL_STORAGE_GET_MEDIA_SERIAL_NUMBER:
        if (Request->BufferLength < sizeof(STORAGE_MEDIA_SERIAL_NUMBER_DATA)) {
            VLOGE("%s STORAGE_GET_MEDIA_SERIAL disk=%u: buffer too small (%u)",
                Via, Request->DiskIndex, Request->BufferLength);
            return FALSE;
        }
        DiskSpoofMediaSerial((PSTORAGE_MEDIA_SERIAL_NUMBER_DATA)Request->Buffer, Request->BufferLength, Request->DiskIndex);
        VLOG("%s STORAGE_GET_MEDIA_SERIAL disk=%u -> spoofed media serial", Via, Request->DiskIndex);
        return TRUE;

    default:
        VLOGE("%s: unhandled IOCTL 0x%08X disk=%u", Via, Request->IoControlCode, Request->DiskIndex);
        return FALSE;
    }
}

NTSTATUS DiskSpoofCompletionGeneric(PDEVICE_OBJECT Device, PIRP Irp, PVOID Context)
{
    PIOC_REQUEST request = (PIOC_REQUEST)Context;

    if (!request) {
        VLOGE("completion: null context");
        return DiskSpoofInvokeOldCompletion(Device, Irp, Context);
    }

    if (!NT_SUCCESS(Irp->IoStatus.Status)) {
        VLOGE("completion %s disk=%u: IRP failed status=0x%08X",
            DiskIoctlName(request->IoControlCode), request->DiskIndex, Irp->IoStatus.Status);
    } else {
        ULONG actualLen = (ULONG)Irp->IoStatus.Information;
        if (actualLen > 0 && actualLen < request->BufferLength)
            request->BufferLength = actualLen;
        DiskSpoofRequestBuffer(request, "completion");
    }

    return DiskSpoofInvokeOldCompletion(Device, Irp, Context);
}

NTSTATUS DiskSpoofCompletionStorageQuery(PDEVICE_OBJECT Device, PIRP Irp, PVOID Context)
{
    return DiskSpoofCompletionGeneric(Device, Irp, Context);
}

NTSTATUS DiskSpoofCompletionSmart(PDEVICE_OBJECT Device, PIRP Irp, PVOID Context)
{
    return DiskSpoofCompletionGeneric(Device, Irp, Context);
}

NTSTATUS DiskSpoofCompletionAtaPass(PDEVICE_OBJECT Device, PIRP Irp, PVOID Context)
{
    return DiskSpoofCompletionGeneric(Device, Irp, Context);
}

NTSTATUS DiskSpoofCompletionProtocol(PDEVICE_OBJECT Device, PIRP Irp, PVOID Context)
{
    return DiskSpoofCompletionGeneric(Device, Irp, Context);
}

NTSTATUS DiskSpoofCompletionMediaSerial(PDEVICE_OBJECT Device, PIRP Irp, PVOID Context)
{
    return DiskSpoofCompletionGeneric(Device, Irp, Context);
}

void DiskSpoofPostProcessDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp, ULONG IoControlCode, ULONG DiskIndex)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    if (!NT_SUCCESS(Irp->IoStatus.Status)) {
        VLOGE("sync %s disk=%u: IRP failed status=0x%08X",
            DiskIoctlName(IoControlCode), DiskIndex, Irp->IoStatus.Status);
        return;
    }

    if (!Irp->AssociatedIrp.SystemBuffer) {
        VLOGE("sync %s disk=%u: null system buffer", DiskIoctlName(IoControlCode), DiskIndex);
        return;
    }

    IOC_REQUEST request = {};
    request.Buffer = Irp->AssociatedIrp.SystemBuffer;
    request.BufferLength = (ULONG)Irp->IoStatus.Information;
    if (request.BufferLength == 0) {
        PIO_STACK_LOCATION ioc = IoGetCurrentIrpStackLocation(Irp);
        request.BufferLength = ioc->Parameters.DeviceIoControl.OutputBufferLength;
    }
    request.DiskIndex = DiskIndex;
    request.IoControlCode = IoControlCode;

    if (IoControlCode == IOCTL_STORAGE_QUERY_PROPERTY) {
        PSTORAGE_PROPERTY_QUERY query = (PSTORAGE_PROPERTY_QUERY)Irp->AssociatedIrp.SystemBuffer;
        request.PropertyId = query->PropertyId;
    }

    DiskSpoofRequestBuffer(&request, "sync");
}

void DiskSpoofPostProcessSystemControl(PDEVICE_OBJECT DeviceObject, PIRP Irp, ULONG DiskIndex)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    if (!NT_SUCCESS(Irp->IoStatus.Status)) {
        VLOGE("WMI disk=%u: IRP failed status=0x%08X", DiskIndex, Irp->IoStatus.Status);
        return;
    }

    PVOID buffer = Irp->AssociatedIrp.SystemBuffer;
    ULONG length = (ULONG)Irp->IoStatus.Information;

    if (!buffer && Irp->MdlAddress)
        buffer = MmGetSystemAddressForMdlSafe(Irp->MdlAddress, NormalPagePriority);

    if (!buffer) {
        VLOGE("WMI disk=%u: no output buffer", DiskIndex);
        return;
    }

    if (length < 512) {
        VLOGE("WMI disk=%u: buffer too small (%u, need >=512)", DiskIndex, length);
        return;
    }

    DiskSpoofWmiBuffer(buffer, length, DiskIndex);
    VLOG("WMI disk=%u len=%u -> spoofed serial only (WMI/IDENTIFY)", DiskIndex, length);
}

static BOOLEAN DiskShouldHookIoctl(
    ULONG IoControlCode,
    PIRP Irp,
    PIO_COMPLETION_ROUTINE* OutRoutine,
    PSTORAGE_PROPERTY_ID OutPropertyId)
{
    switch (IoControlCode) {
    case IOCTL_STORAGE_QUERY_PROPERTY: {
        if (!Irp->AssociatedIrp.SystemBuffer)
            return FALSE;
        PSTORAGE_PROPERTY_QUERY query = (PSTORAGE_PROPERTY_QUERY)Irp->AssociatedIrp.SystemBuffer;
        if (!DiskIsHwidStorageProperty(query->PropertyId))
            return FALSE;
        *OutPropertyId = query->PropertyId;
        *OutRoutine = DiskSpoofCompletionStorageQuery;
        return TRUE;
    }
    case SMART_RCV_DRIVE_DATA:
    case IOCTL_DISK_SMART_SEND_DRIVE_COMMAND:
        *OutRoutine = DiskSpoofCompletionSmart;
        return TRUE;
    case IOCTL_ATA_PASS_THROUGH:
    case IOCTL_ATA_PASS_THROUGH_DIRECT:
        *OutRoutine = DiskSpoofCompletionAtaPass;
        return TRUE;
    case IOCTL_STORAGE_PROTOCOL_COMMAND:
        *OutRoutine = DiskSpoofCompletionProtocol;
        return TRUE;
    case IOCTL_STORAGE_GET_MEDIA_SERIAL_NUMBER:
        *OutRoutine = DiskSpoofCompletionMediaSerial;
        return TRUE;
    case IOCTL_STORAGE_PREDICT_FAILURE:
        *OutRoutine = DiskSpoofCompletionGeneric;
        return TRUE;
    default:
        return FALSE;
    }
}

static NTSTATUS DiskDispatchDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp, PDRIVER_DISPATCH Original)
{
    if (!Original)
        return STATUS_INVALID_DEVICE_REQUEST;

    PIO_STACK_LOCATION ioc = IoGetCurrentIrpStackLocation(Irp);
    ULONG code = ioc->Parameters.DeviceIoControl.IoControlCode;
    ULONG diskIndex = SeedGetDiskIndexFromDevice(DeviceObject);

    InterlockedIncrement(&g_HookDepth);
    if (g_HookDepth > 1) {
        InterlockedDecrement(&g_HookDepth);
        VLOG("IOCTL 0x%08X disk=%u: reentrant pass-through", code, diskIndex);
        return Original(DeviceObject, Irp);
    }

    PIO_COMPLETION_ROUTINE routine = nullptr;
    STORAGE_PROPERTY_ID propertyId = StorageDeviceProperty;
    BOOLEAN syncPost = DiskUsesSyncPostProcess(code);

    if (!syncPost && DiskShouldHookIoctl(code, Irp, &routine, &propertyId)) {
        if (!HooksChangeIoc(ioc, Irp, routine, diskIndex, code, propertyId))
            VLOGE("hook IOCTL 0x%08X (%s) disk=%u: failed to install completion",
                code, DiskIoctlName(code), diskIndex);
        else
            VLOG("hook IOCTL 0x%08X (%s) disk=%u prop=%u", code, DiskIoctlName(code), diskIndex, propertyId);
    }

    NTSTATUS status = Original(DeviceObject, Irp);

    if (syncPost && NT_SUCCESS(Irp->IoStatus.Status))
        DiskSpoofPostProcessDeviceControl(DeviceObject, Irp, code, diskIndex);

    InterlockedDecrement(&g_HookDepth);
    return status;
}

NTSTATUS DiskHookDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    return DiskDispatchDeviceControl(DeviceObject, Irp, HooksGetOriginalDiskDeviceControl());
}

NTSTATUS DiskHookSystemControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PDRIVER_DISPATCH original = HooksGetOriginalDiskSystemControl();
    if (!original)
        return STATUS_INVALID_DEVICE_REQUEST;

    ULONG diskIndex = SeedGetDiskIndexFromDevice(DeviceObject);

    InterlockedIncrement(&g_HookDepth);
    if (g_HookDepth > 1) {
        InterlockedDecrement(&g_HookDepth);
        VLOG("WMI disk=%u: reentrant pass-through", diskIndex);
        return original(DeviceObject, Irp);
    }

    NTSTATUS status = original(DeviceObject, Irp);

    if (NT_SUCCESS(Irp->IoStatus.Status))
        DiskSpoofPostProcessSystemControl(DeviceObject, Irp, diskIndex);

    InterlockedDecrement(&g_HookDepth);
    return status;
}
