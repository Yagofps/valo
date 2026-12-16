#pragma once

#include "types.h"

extern CHAR g_Seed[SEED_LENGTH + 1];
extern BOOLEAN g_SeedInitialized;
extern HOOK_ENTRY g_DiskDeviceControlHook;
extern HOOK_ENTRY g_DiskSystemControlHook;
extern HOOK_ENTRY g_TpmDeviceControlHook;
extern volatile LONG g_HookDepth;

extern const char* const g_SigDiskDeviceControl;
extern const char* const g_SigDiskIoctlSmartReceive;
extern const char* const g_SigDiskIoctlSmartSend;

extern const char* const g_SigWmipGetSMBiosTableData;
extern const char* const g_SigWmipGetSysIds;
extern const char* const g_SigNtosSmbiosPhysRef;
extern const char* const g_SigNtosSmbiosLengthRef;
extern const char* const g_SigNtosWmipSysIdUuidRef;

extern const char* const g_SigTpmEvtIoDeviceControl;
extern const char* const g_SigTpmStackSubmit;
extern const char* const g_SigTpmObtainResult;
extern const char* const g_SigTpmCompleteTpm20Request;

// Disk FDO extension field set in DiskCreateFdo (IDA): DeviceExtension[147] = disk number
#define DISK_FDO_DISK_NUMBER_INDEX 147
