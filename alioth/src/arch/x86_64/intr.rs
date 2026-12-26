// Copyright 2025 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use bitfields::bitfield;

use crate::consts;

consts! {
    pub struct DeliveryMode(u8) {
        FIXED = 0b000;
        LOW_PRIORITY = 0b001;
        SMI = 0b010;
        NMI = 0b100;
        INIT = 0b101;
        STARTUP_IPI = 0b110;
        EXTINT = 0b111;
    }
}

consts! {
    pub struct TriggerMode(u8) {
        EDGE = 0;
        LEVEL = 1;
    }
}

consts! {
    pub struct DestinationMode(u8) {
        PHYSICAL = 0;
        LOGICAL = 1;
    }
}

#[bitfield(u32)]
#[derive(PartialEq, Eq, Hash)]
pub struct MsiAddrLo {
    #[bits(2)]
    __: u8,
    #[bits(1)]
    pub mode: DestinationMode,
    pub redirection: bool,
    pub remappable: bool,
    #[bits(7)]
    pub virt_dest_id_hi: u8,
    pub dest_id: u8,
    #[bits(12)]
    pub identifier: u32,
}

#[bitfield(u32)]
#[derive(PartialEq, Eq, Hash)]
pub struct MsiAddrHi {
    __: u8,
    #[bits(24)]
    pub dest_id_hi: u32,
}

#[bitfield(u32, from_fields = true)]
#[derive(PartialEq, Eq, Hash)]
pub struct MsiData {
    pub vector: u8,
    #[bits(3)]
    pub delivery_mode: DeliveryMode,
    #[bits(3)]
    __: u8,
    pub level: bool,
    #[bits(1)]
    pub trigger_mode: TriggerMode,
    __: u16,
}
