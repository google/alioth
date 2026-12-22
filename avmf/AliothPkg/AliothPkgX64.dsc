## @file
#  Alioth Virtual Machine Firmware (AVMF) X64 Platform Description.
#
#  Inherits the baseline X64 OVMF configuration from upstream EDK2 and
#  overrides only Alioth-specific board, timer, reset, and PCI host bridge
#  implementations.
#
#  Copyright 2026 Google LLC
#
#  Licensed under the Apache License, Version 2.0 (the "License");
#  you may not use this file except in compliance with the License.
#  You may obtain a copy of the License at
#
#      https://www.apache.org/licenses/LICENSE-2.0
#
#  Unless required by applicable law or agreed to in writing, software
#  distributed under the License is distributed on an "AS IS" BASIS,
#  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#  See the License for the specific language governing permissions and
#  limitations under the License.
#
##

[Defines]
!include OvmfPkg/OvmfPkgX64.dsc

[Defines]
  PLATFORM_NAME                  = Alioth
  PLATFORM_GUID                  = 4E7C1A92-8B35-4F1D-A60C-2D9E5F83C147
  OUTPUT_DIRECTORY               = Build/AliothX64
  FLASH_DEFINITION               = OvmfPkg/OvmfPkgX64.fdf

[LibraryClasses]
  TimerLib|PcAtChipsetPkg/Library/AcpiTimerLib/BaseAcpiTimerLib.inf
  ResetSystemLib|AliothPkg/Library/ResetSystemLib/BaseResetSystemLib.inf

[LibraryClasses.common.SEC]
  TimerLib|PcAtChipsetPkg/Library/AcpiTimerLib/BaseAcpiTimerLib.inf

[LibraryClasses.common.PEI_CORE]
  TimerLib|PcAtChipsetPkg/Library/AcpiTimerLib/BaseAcpiTimerLib.inf

[LibraryClasses.common.PEIM]
  TimerLib|PcAtChipsetPkg/Library/AcpiTimerLib/PeiAcpiTimerLib.inf
  OvmfPlatformBoardLib|AliothPkg/Library/PlatformBoardLibAlioth/PlatformBoardLibAlioth.inf

[LibraryClasses.common.DXE_CORE]
  TimerLib|PcAtChipsetPkg/Library/AcpiTimerLib/DxeAcpiTimerLib.inf

[LibraryClasses.common.DXE_RUNTIME_DRIVER]
  TimerLib|PcAtChipsetPkg/Library/AcpiTimerLib/DxeAcpiTimerLib.inf
  ResetSystemLib|AliothPkg/Library/ResetSystemLib/BaseResetSystemLib.inf

[LibraryClasses.common.UEFI_DRIVER]
  TimerLib|PcAtChipsetPkg/Library/AcpiTimerLib/DxeAcpiTimerLib.inf
  ResetSystemLib|AliothPkg/Library/ResetSystemLib/BaseResetSystemLib.inf

[LibraryClasses.common.DXE_DRIVER]
  TimerLib|PcAtChipsetPkg/Library/AcpiTimerLib/DxeAcpiTimerLib.inf
  ResetSystemLib|AliothPkg/Library/ResetSystemLib/BaseResetSystemLib.inf

[LibraryClasses.common.UEFI_APPLICATION]
  TimerLib|PcAtChipsetPkg/Library/AcpiTimerLib/DxeAcpiTimerLib.inf
  ResetSystemLib|AliothPkg/Library/ResetSystemLib/BaseResetSystemLib.inf

[LibraryClasses.common.DXE_SMM_DRIVER]
  TimerLib|PcAtChipsetPkg/Library/AcpiTimerLib/DxeAcpiTimerLib.inf
  ResetSystemLib|AliothPkg/Library/ResetSystemLib/BaseResetSystemLib.inf

[LibraryClasses.common.SMM_CORE]
  TimerLib|PcAtChipsetPkg/Library/AcpiTimerLib/DxeAcpiTimerLib.inf
  ResetSystemLib|AliothPkg/Library/ResetSystemLib/BaseResetSystemLib.inf

[LibraryClasses.common.MM_STANDALONE]
  TimerLib|PcAtChipsetPkg/Library/AcpiTimerLib/StandaloneMmAcpiTimerLib.inf

[LibraryClasses.common.MM_CORE_STANDALONE]
  TimerLib|PcAtChipsetPkg/Library/AcpiTimerLib/StandaloneMmAcpiTimerLib.inf

[PcdsFeatureFlag]
  gUefiOvmfPkgTokenSpaceGuid.PcdOvmfMtrrSetupEnabled|FALSE
  gUefiOvmfPkgTokenSpaceGuid.PcdOvmfLegacyPciAcpiInit|FALSE

[PcdsFixedAtBuild]
  gPcAtChipsetPkgTokenSpaceGuid.PcdAcpiIoPortBaseAddress|0x0600
  gPcAtChipsetPkgTokenSpaceGuid.PcdAcpiIoPciBarRegisterOffset|0x0000

[Components]
  MdeModulePkg/Bus/Pci/PciHostBridgeDxe/PciHostBridgeDxe.inf {
    <LibraryClasses>
      PciHostBridgeLib|AliothPkg/Library/PciHostBridgeLib/PciHostBridgeLib.inf
      PciHostBridgeUtilityLib|OvmfPkg/Library/PciHostBridgeUtilityLib/PciHostBridgeUtilityLib.inf
      NULL|OvmfPkg/Library/PlatformHasIoMmuLib/PlatformHasIoMmuLib.inf
  }
