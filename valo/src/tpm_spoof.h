#pragma once

#include "types.h"

NTSTATUS TpmHookDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp);
PDRIVER_DISPATCH TpmGetOriginalDeviceControl(void);
