#pragma once

#include "types.h"

PVOID SigFindInModule(PVOID ModuleBase, ULONG ModuleSize, const char* Pattern);
PVOID SigFindInRange(PVOID Start, ULONG Size, const char* Pattern);
PVOID SigFindInDriver(const wchar_t* DriverName, const char* Pattern);
BOOLEAN SigValidateDiskModule(void);
BOOLEAN SigValidateTpmModule(void);
