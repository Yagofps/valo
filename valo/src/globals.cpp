#include "globals.h"
#include "seed_config.h"

CHAR g_Seed[SEED_LENGTH + 1] = SPOOFER_SEED;

BOOLEAN g_SeedInitialized = FALSE;
HOOK_ENTRY g_DiskDeviceControlHook = {};
HOOK_ENTRY g_DiskSystemControlHook = {};
HOOK_ENTRY g_TpmDeviceControlHook = {};
volatile LONG g_HookDepth = 0;

const char* const g_SigDiskDeviceControl =
    "48 89 5C 24 ? 55 56 57 41 56 41 57 48 83 EC 60 48 8B 05 ? ? ? ? 48 33 C4 48 89 44 24 ? 48 8B AA";

const char* const g_SigDiskIoctlSmartReceive =
    "48 8B C4 48 89 58 ? 48 89 68 ? 48 89 70 ? 57 41 54 41 55 41 56 41 57 48 81 EC 80 00 00 00 4C 8B 69 ? 0F 57 C0 48 8B B2";

const char* const g_SigDiskIoctlSmartSend =
    "48 8B C4 48 89 58 ? 48 89 68 ? 48 89 70 ? 57 41 54 41 55 41 56 41 57 48 81 EC 80 00 00 00 4C 8B 69 ? 0F 57 C0 48 8B 9A";

// ntoskrnl.exe 10.0.19045 – IDA make_signature_for_function / make_signature
const char* const g_SigWmipGetSMBiosTableData =
    "48 89 5C 24 ? 48 89 6C 24 ? 48 89 74 24 ? 57 48 83 EC 20 49 8B D8 48 8B FA";

const char* const g_SigWmipGetSysIds =
    "48 8B C4 4C 89 48 ? 4C 89 40 ? 48 89 50 ? 48 89 48 ? 53 56 57 41 54 41 55 41 56 41 57 48 83 EC 60 4D 8B F9";

// WmipGetSMBiosTableData+0xA9  mov rcx, WmipSMBiosTablePhysicalAddress
const char* const g_SigNtosSmbiosPhysRef =
    "48 8B 0D ? ? ? ? 48 85 C9 0F 84 ? ? ? ? 48 8B D0";

// WmipGetSMBiosTableData+0x49  mov eax, WmipSMBiosTableLength; cmp [rdi], eax
const char* const g_SigNtosSmbiosLengthRef =
    "8B 05 ? ? ? ? 39 07";

// WmipGetSysIds+0x82  mov rcx, WmipSysIdUuid; mov [rdi], rcx
const char* const g_SigNtosWmipSysIdUuidRef =
    "48 8B 0D ? ? ? ? 48 89 0F";

// tpm.sys 10.0.19041 – IDA make_signature_for_function
const char* const g_SigTpmEvtIoDeviceControl =
    "4C 8B DC 49 89 5B ? 56";

const char* const g_SigTpmStackSubmit =
    "4C 8B DC 49 89 5B ? 49 89 73 ? 49 89 7B";

const char* const g_SigTpmObtainResult =
    "40 53 55 56 57 41 54 41 55 41 56";

const char* const g_SigTpmCompleteTpm20Request =
    "48 89 5C 24 ? 57 48 83 EC 30 8B FA";
