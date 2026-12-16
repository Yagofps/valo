#pragma once

// ndis.sys 10.0.19041.1 - all RVAs/offsets hardcoded from IDA (image base 0x1C0000000).
// No signature scanning for NDIS - everything is resolved by RVA.

// _NDIS_MINIPORT_BLOCK
#define NDIS_MINIPORT_GENERAL_ATTRIBUTES_OFF  0xFC8u
#define NDIS_MINIPORT_NEXT_GLOBAL_OFF         0xF08u
#define NDIS_MINIPORT_HIGHEST_FILTER_OFF      0x800u
#define NDIS_FILTER_IF_BLOCK_OFF              0x2B8u
#define NDIS_MINIPORT_IF_INDEX_OFF            0xFD8u  // IfIndex (IDA ndisGetMiniportInfo)

// GeneralAttributes / NDIS_IF_BLOCK MAC fields
#define NDIS_ATTR_CURRENT_MAC_LENGTH_OFF      0x464u
#define NDIS_ATTR_CURRENT_MAC_ADDRESS_OFF     0x466u
#define NDIS_ATTR_PERMANENT_MAC_LENGTH_OFF    0x486u
#define NDIS_ATTR_PERMANENT_MAC_ADDRESS_OFF   0x488u

#define NDIS_IF_PHYS_ADDRESS_LENGTH_OFF       0x464u
#define NDIS_IF_PHYS_ADDRESS_OFF              0x466u

// _NDIS_REQ_TRACKER / NDIS_OID_REQUEST
#define NDIS_TRACKER_OID_REQUEST_OFF          0x20u
#define NDIS_TRACKER_STATUS_OFF               0x28u
#define NDIS_OID_REQUEST_OID_OFF              0x20u
#define NDIS_OID_REQUEST_BUFFER_OFF           0x28u
#define NDIS_OID_REQUEST_BUFFER_LENGTH_OFF    0x30u
#define NDIS_OID_REQUEST_BYTES_WRITTEN_OFF    0x34u

#define NDIS_IF_UPDATE_STACK_INIT_BYTES       0x1Du

// Global RVAs (IDA .data addresses - 0x1C0000000)
#define NDIS_RVA_MINIPORT_LIST                0xE5050u  // ndisMiniportList
#define NDIS_RVA_MINIPORT_LIST_LOCK           0xE5A98u  // ndisMiniportListLock

// Function RVAs (IDA .text addresses - 0x1C0000000)
#define NDIS_RVA_OID_PRE_ETH_ADDRESS          0x8EB0u   // ndisOidPreEthAddress
#define NDIS_RVA_IF_UPDATE_CURRENT_MAC        0xB2418u  // ndisIfUpdateCurrentMacAddress
#define NDIS_RVA_GET_MINIPORT_INFO            0x6D7A0u  // ndisGetMiniportInfo

#define NDIS_IF_UPDATE_HOOK_BYTES             14u
#define NDIS_IF_UPDATE_PASSTHROUGH_BYTES      0x1Du   // prologue through sub rsp,20h -> jmp to mov rbp,rcx

#define NDIS_GET_MINIPORT_INFO_HOOK_BYTES     14u
#define NDIS_GET_MINIPORT_INFO_PASSTHROUGH_BYTES 0x1Cu // through sub rsp,208h -> jmp to security cookie load

#define NDIS_OID_PRE_ETH_HOOK_BYTES           14u
#define NDIS_OID_PRE_ETH_PASSTHROUGH_BYTES    14u     // through mov rbx,[rcx+20h] -> jmp to mov rdx,[rcx]
