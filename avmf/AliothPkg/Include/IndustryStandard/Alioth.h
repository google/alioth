/** @file
  Alioth Platform specific constants.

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

#ifndef ALIOTH_H_
#define ALIOTH_H_

#define ALIOTH_HOSTBRIDGE_VENDOR_ID      0x1AE0
#define ALIOTH_HOSTBRIDGE_DEVICE_ID      0x00C8
#define ALIOTH_ACPI_SHUTDOWN_IO_ADDRESS  0x0600
#define ALIOTH_ACPI_SHUTDOWN_VALUE       ((1 << 5) | (5 << 2))
#define ALIOTH_ACPI_RESET_IO_ADDRESS     0x0604
#define ALIOTH_ACPI_RESET_VALUE          0x72
#define ALIOTH_ACPI_TIMER_IO_ADDRESS     0x0608

#define ALIOTH_PCIE_MMIO_32_PREF_BASE      0x80000000
#define ALIOTH_PCIE_MMIO_32_PREF_SIZE      0x20000000
#define ALIOTH_PCIE_MMIO_32_NON_PREF_BASE  0xA0000000
#define ALIOTH_PCIE_MMIO_32_NON_PREF_SIZE  0x20000000

#define ALIOTH_MMIO_32_BASE  0x80000000
#define ALIOTH_MMIO_32_SIZE  0x70000000

#endif // ALIOTH_H_
