#pragma once

#include "types.h"

NTSTATUS DiskHookDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp);
NTSTATUS DiskHookSystemControl(PDEVICE_OBJECT DeviceObject, PIRP Irp);

NTSTATUS DiskSpoofCompletionStorageQuery(PDEVICE_OBJECT Device, PIRP Irp, PVOID Context);
NTSTATUS DiskSpoofCompletionSmart(PDEVICE_OBJECT Device, PIRP Irp, PVOID Context);
NTSTATUS DiskSpoofCompletionAtaPass(PDEVICE_OBJECT Device, PIRP Irp, PVOID Context);
NTSTATUS DiskSpoofCompletionProtocol(PDEVICE_OBJECT Device, PIRP Irp, PVOID Context);
NTSTATUS DiskSpoofCompletionMediaSerial(PDEVICE_OBJECT Device, PIRP Irp, PVOID Context);
NTSTATUS DiskSpoofCompletionGeneric(PDEVICE_OBJECT Device, PIRP Irp, PVOID Context);

void DiskSpoofPostProcessDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp, ULONG IoControlCode, ULONG DiskIndex);
void DiskSpoofPostProcessSystemControl(PDEVICE_OBJECT DeviceObject, PIRP Irp, ULONG DiskIndex);

void DiskSpoofStorageQueryBuffer(PVOID Buffer, ULONG BufferLength, STORAGE_PROPERTY_ID PropertyId, ULONG DiskIndex);
void DiskSpoofStorageDescriptor(PSTORAGE_DEVICE_DESCRIPTOR Desc, ULONG BufferLength, ULONG DiskIndex);
void DiskSpoofAtaIdentify(PUCHAR IdentifyData, ULONG DiskIndex);
void DiskSpoofSmartBuffer(PVOID Buffer, ULONG BufferLength, ULONG DiskIndex);
void DiskSpoofWmiBuffer(PVOID Buffer, ULONG BufferLength, ULONG DiskIndex);
