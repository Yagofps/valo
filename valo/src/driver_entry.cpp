#include "globals.h"
#include "sig.h"
#include "sig_nt.h"
#include "sig_ndis.h"
#include "seed.h"
#include "hooks.h"
#include "smbios_spoof.h"
#include "mac_spoof.h"

// Stealth: no device objects, symbolic links, registry keys, threads, or work items.
// Patches SMBIOS table in place; hooks disk.sys / tpm.sys / ndis.sys.

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(DriverObject);
    UNREFERENCED_PARAMETER(RegistryPath);

    LOG("[SpooferDriver] DriverEntry - disk + SMBIOS + TPM + MAC spoofer (no objects)");

    if (!SigValidateDiskModule()) {
        LOG("[SpooferDriver] WARNING: disk.sys signature validation failed - hooks still installed");
    }

    if (!SigValidateTpmModule()) {
        LOG("[SpooferDriver] WARNING: tpm.sys signature validation failed - TPM hook still installed");
    }

    if (!SigValidateNdisModule()) {
        LOG("[SpooferDriver] WARNING: ndis.sys signature validation failed - MAC spoof still installed");
    }

    NTSTATUS status = SeedInitialize();
    if (!NT_SUCCESS(status)) {
        LOG("[SpooferDriver] SeedInitialize failed: 0x%08X", status);
        return status;
    }

    status = SmbiosPatchAll();
    if (!NT_SUCCESS(status)) {
        LOG("[SpooferDriver] WARNING: SmbiosPatchAll failed: 0x%08X", status);
    }

    status = RegistryPatchHardwareDescription();
    if (!NT_SUCCESS(status)) {
        LOG("[SpooferDriver] WARNING: RegistryPatchHardwareDescription failed: 0x%08X", status);
    }

    status = HooksInstallAll();
    if (!NT_SUCCESS(status)) {
        LOG("[SpooferDriver] HooksInstallAll failed: 0x%08X", status);
        return status;
    }

    status = MacSpoofInitialize();
    if (!NT_SUCCESS(status)) {
        LOG("[SpooferDriver] WARNING: MacSpoofInitialize failed: 0x%08X", status);
    }

    LOG("[SpooferDriver] Spoofer active (SMBIOS + registry patched, disk + TPM hooks, MAC ndis)");
    LOG("[SpooferDriver] Verbose IOCTL logs appear when disks are queried; failures use FAIL prefix");
    return STATUS_SUCCESS;
}
