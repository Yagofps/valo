#include "seed.h"
#include "globals.h"
#include "seed_config.h"

static ULONG64 SeedMix(ULONG64 value)
{
    value ^= value >> 30;
    value *= 0xBF58476D1CE4E5B9ULL;
    value ^= value >> 27;
    value *= 0x94D049BB133111EBULL;
    value ^= value >> 31;
    return value;
}

static ULONG64 SeedForDisk(ULONG DiskIndex, ULONG SubSeed)
{
    ULONG64 state = 0;
    for (ULONG i = 0; i < SEED_LENGTH; ++i)
        state = (state << 8) | (UCHAR)g_Seed[i];

    state ^= ((ULONG64)DiskIndex + 1) * 0x9E3779B97F4A7C15ULL;
    state ^= ((ULONG64)SubSeed + 1) * 0xD6E8FEB86659FD93ULL;
    return SeedMix(state);
}

static void SeedFillAlphanumeric(ULONG DiskIndex, ULONG SubSeed, PCHAR Out, ULONG OutSize)
{
    static const char charset[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    ULONG64 state = SeedForDisk(DiskIndex, SubSeed);

    if (!Out || OutSize == 0)
        return;

    for (ULONG i = 0; i < OutSize - 1; ++i) {
        state = SeedMix(state + i);
        Out[i] = charset[state % (sizeof(charset) - 1)];
    }
    Out[OutSize - 1] = '\0';
}

NTSTATUS SeedInitialize(void)
{
    RtlStringCbCopyA(g_Seed, sizeof(g_Seed), SPOOFER_SEED);
    g_SeedInitialized = TRUE;
    LOG("[SpooferDriver] Seed active (20-char config, no registry)");
    return STATUS_SUCCESS;
}

void SeedGetDiskSerial(ULONG DiskIndex, PCHAR OutSerial, ULONG OutSize)
{
    SeedGetDiskSerialMatched(DiskIndex, nullptr, 0, OutSerial, OutSize);
}

static ULONG SeedTrimmedLength(PCCHAR Value, ULONG MaxLen)
{
    ULONG len = 0;

    if (!Value || MaxLen == 0)
        return 0;

    for (ULONG i = 0; i < MaxLen; ++i) {
        if (Value[i] == '\0')
            break;
        if (Value[i] != ' ')
            len = i + 1;
    }
    return len;
}

static ULONG SeedLeadingLetterPrefixLen(PCCHAR Value, ULONG Length)
{
    ULONG count = 0;

    for (ULONG i = 0; i < Length; ++i) {
        CHAR c = Value[i];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
            ++count;
            if (count >= 6)
                break;
        } else {
            break;
        }
    }

    if (count >= 2)
        return count;

    return 0;
}

static BOOLEAN SeedIsSeparator(CHAR Value)
{
    return Value == '_' || Value == '-' || Value == '.' || Value == ' ';
}

static CHAR SeedRandomFromCharset(ULONG64* State, PCCHAR Charset)
{
    ULONG charsetLen = (ULONG)strlen(Charset);
    *State = SeedMix(*State + 1);
    return Charset[*State % charsetLen];
}

static CHAR SeedSpoofMatchingChar(ULONG64* State, CHAR Original)
{
    if (Original >= '0' && Original <= '9')
        return SeedRandomFromCharset(State, "0123456789");
    if (Original >= 'A' && Original <= 'F')
        return SeedRandomFromCharset(State, "0123456789ABCDEF");
    if (Original >= 'a' && Original <= 'f')
        return SeedRandomFromCharset(State, "0123456789abcdef");
    if (Original >= 'A' && Original <= 'Z')
        return SeedRandomFromCharset(State, "ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    if (Original >= 'a' && Original <= 'z')
        return SeedRandomFromCharset(State, "abcdefghijklmnopqrstuvwxyz");

    return SeedRandomFromCharset(State, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ");
}

void SeedGetDiskSerialMatched(ULONG DiskIndex, PCCHAR Original, ULONG OriginalLen, PCHAR OutSerial, ULONG OutSize)
{
    if (!OutSerial || OutSize == 0)
        return;

    ULONG targetLen = SeedTrimmedLength(Original, OriginalLen);
    if (targetLen == 0) {
        SeedFillAlphanumeric(DiskIndex, 0, OutSerial, min(20UL, OutSize - 1) + 1);
        return;
    }

    targetLen = min(targetLen, OutSize - 1);

    if (!Original || OriginalLen == 0) {
        SeedFillAlphanumeric(DiskIndex, 0, OutSerial, targetLen + 1);
        return;
    }

    ULONG prefixLen = SeedLeadingLetterPrefixLen(Original, targetLen);
    ULONG64 state = SeedForDisk(DiskIndex, 0);

    for (ULONG i = 0; i < targetLen; ++i) {
        CHAR orig = Original[i];

        if (i < prefixLen) {
            OutSerial[i] = orig;
        } else if (SeedIsSeparator(orig)) {
            OutSerial[i] = orig;
        } else {
            OutSerial[i] = SeedSpoofMatchingChar(&state, orig);
        }
    }

    OutSerial[targetLen] = '\0';
}

ULONG SeedGetDiskIndexFromDevice(PDEVICE_OBJECT DeviceObject)
{
    if (!DeviceObject || !DeviceObject->DeviceExtension)
        return 0;

    PULONG ext = (PULONG)DeviceObject->DeviceExtension;
    ULONG diskNumber = ext[DISK_FDO_DISK_NUMBER_INDEX];

    if (diskNumber >= MAX_DISK_INDEX)
        diskNumber %= MAX_DISK_INDEX;

    return diskNumber;
}

static ULONG SeedSmbiosDiskIndex(ULONG StructureType, ULONG Instance)
{
    ULONG index = 128 + StructureType * 8 + Instance;
    if (index >= MAX_DISK_INDEX)
        index %= MAX_DISK_INDEX;
    return index;
}

void SeedGetSmbiosSerialMatched(
    ULONG StructureType,
    ULONG Instance,
    ULONG FieldId,
    PCCHAR Original,
    ULONG OriginalLen,
    PCHAR OutSerial,
    ULONG OutSize)
{
    ULONG diskIndex = SeedSmbiosDiskIndex(StructureType, Instance);
    SeedGetDiskSerialMatched(diskIndex + FieldId, Original, OriginalLen, OutSerial, OutSize);
}

void SeedFillSmbiosBinary(ULONG StructureType, ULONG Instance, ULONG FieldId, PUCHAR Dest, ULONG Length)
{
    ULONG64 state = 0;
    ULONG diskIndex = SeedSmbiosDiskIndex(StructureType, Instance);

    for (ULONG i = 0; i < SEED_LENGTH; ++i)
        state = (state << 8) | (UCHAR)g_Seed[i];

    state ^= ((ULONG64)(diskIndex + FieldId) + 1) * 0x9E3779B97F4A7C15ULL;
    state ^= 0xD6E8FEB86659FD93ULL;

    for (ULONG i = 0; i < Length; ++i) {
        state ^= state >> 30;
        state *= 0xBF58476D1CE4E5B9ULL;
        state ^= state >> 27;
        state *= 0x94D049BB133111EBULL;
        state ^= state >> 31;
        Dest[i] = (UCHAR)(state & 0xFF);
    }
}

void SeedFillTpmEkBinary(ULONG FieldId, PUCHAR Dest, ULONG Length)
{
    if (!Dest || Length == 0)
        return;

    ULONG64 state = 0;
    for (ULONG i = 0; i < SEED_LENGTH; ++i)
        state = (state << 8) | (UCHAR)g_Seed[i];

    state ^= ((ULONG64)FieldId + 1) * 0xA24BAED4963EE407ULL;
    state ^= 0x9E3779B97F4A7C15ULL;

    for (ULONG i = 0; i < Length; ++i) {
        UCHAR original = Dest[i];
        state = SeedMix(state + i + 0x54504D45ULL);

        if (original == 0)
            Dest[i] = (UCHAR)(state & 0xFF);
        else
            Dest[i] = (UCHAR)SeedSpoofMatchingChar(&state, (CHAR)original);
    }
}

void SeedGetMacAddress(ULONG AdapterIndex, PUCHAR OutMac, ULONG OutLen, PCUCHAR Original)
{
    UCHAR generated[6] = {};
    ULONG copyLen = 0;

    if (!OutMac || OutLen == 0)
        return;

    SeedFillSmbiosBinary(0x4D, AdapterIndex, 0, generated, sizeof(generated));
    generated[0] = (UCHAR)((generated[0] & 0xFC) | 0x02);

    if (Original && OutLen >= 6) {
        if ((Original[0] & 0x02) == 0)
            generated[0] &= 0xFD;
    }

    copyLen = min(OutLen, sizeof(generated));
    RtlCopyMemory(OutMac, generated, copyLen);
}
