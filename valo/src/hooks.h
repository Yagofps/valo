#pragma once

#include "types.h"

NTSTATUS HooksInstallAll(void);
void HooksRemoveAll(void);
BOOLEAN HooksChangeIoc(PIO_STACK_LOCATION Ioc, PIRP Irp, PIO_COMPLETION_ROUTINE Routine, ULONG DiskIndex, ULONG IoControlCode, STORAGE_PROPERTY_ID PropertyId);

PDRIVER_DISPATCH HooksGetOriginalDiskDeviceControl(void);
PDRIVER_DISPATCH HooksGetOriginalDiskSystemControl(void);
