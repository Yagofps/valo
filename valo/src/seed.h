#pragma once

#include "types.h"

NTSTATUS SeedInitialize(void);
void SeedGetDiskSerial(ULONG DiskIndex, PCHAR OutSerial, ULONG OutSize);
void SeedGetDiskSerialMatched(ULONG DiskIndex, PCCHAR Original, ULONG OriginalLen, PCHAR OutSerial, ULONG OutSize);
void SeedGetSmbiosSerialMatched(
    ULONG StructureType,
    ULONG Instance,
    ULONG FieldId,
    PCCHAR Original,
    ULONG OriginalLen,
    PCHAR OutSerial,
    ULONG OutSize);
void SeedFillSmbiosBinary(ULONG StructureType, ULONG Instance, ULONG FieldId, PUCHAR Dest, ULONG Length);
void SeedFillTpmEkBinary(ULONG FieldId, PUCHAR Dest, ULONG Length);
void SeedGetMacAddress(ULONG AdapterIndex, PUCHAR OutMac, ULONG OutLen, PCUCHAR Original);
ULONG SeedGetDiskIndexFromDevice(PDEVICE_OBJECT DeviceObject);
