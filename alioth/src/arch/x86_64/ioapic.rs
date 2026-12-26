// Copyright 2026 Google LLC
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

use crate::arch::x86_64::intr::{DeliveryMode, DestinationMode, TriggerMode};

pub const IOREGSEL: u64 = 0x00;
pub const IOWIN: u64 = 0x10;

pub const IOAPICID: u8 = 0x00;
pub const IOAPICVER: u8 = 0x01;
pub const IOAPICARB: u8 = 0x02;
pub const IOREDTBL_BASE: u8 = 0x10;
pub const IOREDTBL_MAX: u8 = 0x3f;

pub const NUM_PINS: u8 = 24;

pub const IOAPIC_VER: u8 = 0x11;

#[bitfield(u32)]
#[derive(PartialEq, Eq, Hash)]
pub struct RegId {
    #[bits(24)]
    __: u32,
    #[bits(4)]
    pub id: u8,
    #[bits(4)]
    __: u8,
}

#[bitfield(u32, from_fields = true)]
#[derive(PartialEq, Eq, Hash)]
pub struct RegVer {
    #[bits(8)]
    pub version: u8,
    __: u8,
    #[bits(8)]
    pub max_entry: u8,
    __: u8,
}

#[bitfield(u64)]
#[derive(PartialEq, Eq, Hash)]
pub struct RedirectEntry {
    pub vector: u8,
    #[bits(3)]
    pub delivery_mode: DeliveryMode,
    #[bits(1)]
    pub dest_mode: DestinationMode,
    pub delivery_status: bool,
    pub polarity: bool,
    pub irr: bool,
    #[bits(1)]
    pub trigger_mode: TriggerMode,
    pub masked: bool,
    __: u32,
    #[bits(7)]
    pub virt_dest_id_hi: u8,
    pub dest_id: u8,
}
