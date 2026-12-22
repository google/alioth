/** @file
  Alioth implementation of OvmfPlatformBoardLib.

  Copyright 2026 Google LLC

  Licensed under the Apache License, Version 2.0 (the "License");
  you may not use this file except in compliance with the License.
  You may obtain a copy of the License at

      https://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.

**/

#include <PiPei.h>
#include <IndustryStandard/Alioth.h>
#include <Library/DebugLib.h>
#include <Library/HobLib.h>
#include <Library/IoLib.h>
#include <Library/OvmfPlatformBoardLib.h>
#include <Library/PcdLib.h>
#include <Library/PciLib.h>
#include <OvmfPlatforms.h>

STATIC
VOID
AddIoMemoryBaseSizeHob (
  IN EFI_PHYSICAL_ADDRESS  MemoryBase,
  IN UINT64                MemorySize
  )
{
  BuildResourceDescriptorHob (
    EFI_RESOURCE_MEMORY_MAPPED_IO,
    EFI_RESOURCE_ATTRIBUTE_PRESENT     |
    EFI_RESOURCE_ATTRIBUTE_INITIALIZED |
    EFI_RESOURCE_ATTRIBUTE_UNCACHEABLE |
    EFI_RESOURCE_ATTRIBUTE_TESTED,
    MemoryBase,
    MemorySize
    );
}

STATIC
VOID
AddReservedMemoryBaseSizeHob (
  IN EFI_PHYSICAL_ADDRESS  MemoryBase,
  IN UINT64                MemorySize
  )
{
  BuildResourceDescriptorHob (
    EFI_RESOURCE_MEMORY_RESERVED,
    EFI_RESOURCE_ATTRIBUTE_PRESENT     |
    EFI_RESOURCE_ATTRIBUTE_INITIALIZED |
    EFI_RESOURCE_ATTRIBUTE_UNCACHEABLE |
    EFI_RESOURCE_ATTRIBUTE_TESTED,
    MemoryBase,
    MemorySize
    );
}

VOID
EFIAPI
PlatformBoardDetectHostBridge (
  IN OUT EFI_HOB_PLATFORM_INFO  *PlatformInfoHob
  )
{
  PlatformInfoHob->HostBridgeDevId = PciRead16 (OVMF_HOSTBRIDGE_DID);
}

EFI_STATUS
EFIAPI
PlatformBoardScanE820 (
  IN     E820_SCAN_CALLBACK     Callback,
  IN OUT EFI_HOB_PLATFORM_INFO  *PlatformInfoHob
  )
{
  return EFI_UNSUPPORTED;
}

PLATFORM_ADDRESS_WIDTH_MODE
EFIAPI
PlatformBoardGetAddressWidthMode (
  IN CONST EFI_HOB_PLATFORM_INFO  *PlatformInfoHob
  )
{
  return PlatformAddressWidthMinimize;
}

VOID
EFIAPI
PlatformBoardInitUc32Base (
  IN OUT EFI_HOB_PLATFORM_INFO  *PlatformInfoHob
  )
{
  PlatformInfoHob->Uc32Size = ALIOTH_MMIO_32_SIZE;
  PlatformInfoHob->Uc32Base = ALIOTH_MMIO_32_BASE;
}

VOID
EFIAPI
PlatformBoardInitMemMap (
  IN OUT EFI_HOB_PLATFORM_INFO  *PlatformInfoHob
  )
{
  UINT64  PciExBarBase;
  UINT32  PciBase;
  UINT32  PciSize;

  PciBase      = PlatformInfoHob->Uc32Base;
  PciExBarBase = PcdGet64 (PcdPciExpressBaseAddress);
  ASSERT (PlatformInfoHob->LowMemory <= PciExBarBase);
  ASSERT (PciExBarBase <= MAX_UINT32 - SIZE_256MB);
  PciSize = (UINT32)(PciExBarBase - PciBase);

  AddIoMemoryBaseSizeHob (PciBase, PciSize);

  PlatformInfoHob->PcdPciMmio32Base = ALIOTH_PCIE_MMIO_32_NON_PREF_BASE;
  PlatformInfoHob->PcdPciMmio32Size = ALIOTH_PCIE_MMIO_32_NON_PREF_SIZE;

  AddIoMemoryBaseSizeHob (0xFEC00000, SIZE_4KB);      // io-apic
  AddIoMemoryBaseSizeHob (0xFED00000, SIZE_4KB);      // hpet
  AddIoMemoryBaseSizeHob (0xFED40000, SIZE_4KB * 16); // tpm

  AddReservedMemoryBaseSizeHob (PciExBarBase, SIZE_256MB);
  BuildMemoryAllocationHob (
    PciExBarBase,
    SIZE_256MB,
    EfiReservedMemoryType
    );

  AddIoMemoryBaseSizeHob (PcdGet32 (PcdCpuLocalApicBaseAddress), SIZE_1MB);

  BuildResourceDescriptorHob (
    EFI_RESOURCE_IO,
    EFI_RESOURCE_ATTRIBUTE_PRESENT     |
    EFI_RESOURCE_ATTRIBUTE_INITIALIZED,
    0x1000,
    0xF000
    );

  PlatformInfoHob->PcdPciIoBase = 0x1000;
  PlatformInfoHob->PcdPciIoSize = 0xF000;
}

VOID
EFIAPI
PlatformBoardMiscInit (
  IN OUT EFI_HOB_PLATFORM_INFO  *PlatformInfoHob
  )
{
  IoOr8 (0x92, BIT1);
}

UINTN
EFIAPI
PlatformBoardGetCpuHotplugBase (
  IN CONST EFI_HOB_PLATFORM_INFO  *PlatformInfoHob
  )
{
  return 0;
}
