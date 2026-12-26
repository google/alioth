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

use std::io::ErrorKind;

use assert_matches::assert_matches;

use crate::arch::x86_64::intr::{DeliveryMode, DestinationMode, TriggerMode};
use crate::arch::x86_64::ioapic::{
    IOAPIC_VER, IOAPICARB, IOAPICID, IOAPICVER, IOREGSEL, IOWIN, NUM_PINS, RedirectEntry, RegVer,
};
use crate::device::Pause;
use crate::hv::MsiSender;
use crate::hv::tests::TestMsiSender;
use crate::mem::emulated::{Action, Mmio};

use super::IoApic;

#[test]
fn test_ioapic_read_write() {
    let io_apic = IoApic::new(TestMsiSender::default());

    // Write to select register
    io_apic.write(IOREGSEL, 4, 0x10).unwrap();
    assert_eq!(io_apic.read(IOREGSEL, 4).unwrap(), 0x10);

    // Write to window register
    io_apic.write(IOWIN, 4, 0x12345678).unwrap();

    // Read back from window register
    assert_eq!(io_apic.read(IOWIN, 4).unwrap(), 0x12345678);

    // Select upper part of redirection table entry
    io_apic.write(IOREGSEL, 4, 0x11).unwrap();

    // Write to window register
    io_apic.write(IOWIN, 4, 0xabcdef00).unwrap();

    // Read back from window register
    assert_eq!(io_apic.read(IOWIN, 4).unwrap(), 0xabcdef00);

    // Check redirection table entry
    let regs = io_apic.regs.lock();
    assert_eq!(regs.redirtbl[0].into_bits(), 0xabcdef0012345678);
}

/// Configure redirection table entry for pin `pin` with `vector` and `dest`.
/// physical, edge triggered.
pub(crate) fn enable_pin<M: MsiSender>(io_apci: &IoApic<M>, pin: u8, vector: u8, dest: u8) {
    let mut redirtbl_entry = RedirectEntry::new();
    redirtbl_entry.set_vector(vector);
    redirtbl_entry.set_dest_id(dest);
    // IOREDTBL for pin 4 is at registers 0x10 + pin * 2
    let offset = 0x10 + (pin as u64 * 2);
    io_apci.write(IOREGSEL, 4, offset).unwrap();
    io_apci
        .write(IOWIN, 4, redirtbl_entry.into_bits() & 0xffffffff)
        .unwrap();
    io_apci.write(IOREGSEL, 4, offset + 1).unwrap();
    io_apci
        .write(IOWIN, 4, redirtbl_entry.into_bits() >> 32)
        .unwrap();
}

#[test]
fn test_ioapic_service_pin() {
    let msi_sender = TestMsiSender::default();
    let messages = msi_sender.messages.clone();
    let io_apic = IoApic::new(msi_sender);

    enable_pin(&io_apic, 4, 0x24, 2);

    // Service pin 4
    io_apic.service_pin(4).unwrap();

    // Check that an MSI was sent
    let messages = messages.lock();
    // Expected addr: 0xfee00000 | (dest << 12) = 0xFEE02000
    // Expected data: (trigger_mode=0 << 15) | (delivery_mode=0 << 8) | vector=0x24 = 0x24
    assert_matches!(messages.as_slice(), [(0xfee02000, 0x24)]);
}

#[test]
fn test_ioapic_id_ver_arb_widths_and_pause() {
    let io_apic = IoApic::new(TestMsiSender::default());
    assert_eq!(io_apic.size(), 0x100);
    assert_matches!(io_apic.pause(), Ok(()));
    assert_matches!(io_apic.resume(), Ok(()));

    // IOAPICVER reports version 0x11 and max_entry = NUM_PINS - 1; writes are ignored.
    io_apic.write(IOREGSEL, 4, IOAPICVER as u64).unwrap();
    let expected_ver = RegVer::from_fields(IOAPIC_VER, NUM_PINS - 1).into_bits() as u64;
    assert_eq!(io_apic.read(IOWIN, 4).unwrap(), expected_ver);
    io_apic.write(IOWIN, 4, 0xffff_ffff).unwrap();
    assert_eq!(io_apic.read(IOWIN, 4).unwrap(), expected_ver);

    // IOAPICID masks writes to bits 27:24 and reflects in both IOAPICID and IOAPICARB.
    io_apic.write(IOREGSEL, 4, IOAPICID as u64).unwrap();
    io_apic.write(IOWIN, 4, 0xffff_ffff).unwrap();
    assert_eq!(io_apic.read(IOWIN, 4).unwrap(), 0x0f00_0000);
    io_apic.write(IOREGSEL, 4, IOAPICARB as u64).unwrap();
    assert_eq!(io_apic.read(IOWIN, 4).unwrap(), 0x0f00_0000);
    io_apic.write(IOWIN, 4, 0).unwrap();
    assert_eq!(io_apic.read(IOWIN, 4).unwrap(), 0x0f00_0000);

    // Non-32-bit widths and unknown offsets / indirect selectors are ignored.
    assert_eq!(io_apic.read(IOREGSEL, 2).unwrap(), 0);
    assert_matches!(io_apic.write(IOREGSEL, 1, 0x10), Ok(Action::None));
    assert_eq!(io_apic.read(0x40, 4).unwrap(), 0);
    assert_matches!(io_apic.write(0x40, 4, 0x1234), Ok(Action::None));
    io_apic.write(IOREGSEL, 4, 0x40).unwrap();
    assert_eq!(io_apic.read(IOWIN, 4).unwrap(), 0);
    assert_matches!(io_apic.write(IOWIN, 4, 0x1234), Ok(Action::None));
}

#[test]
fn test_ioapic_service_pin_filtering_and_errors() {
    let msi_sender = TestMsiSender::default();
    let messages = msi_sender.messages.clone();
    let io_apic = IoApic::new(msi_sender);

    let write_entry = |pin: u8, entry: RedirectEntry| {
        let sel = 0x10 + (pin as u64 * 2);
        io_apic.write(IOREGSEL, 4, sel).unwrap();
        io_apic
            .write(IOWIN, 4, entry.into_bits() & 0xffff_ffff)
            .unwrap();
        io_apic.write(IOREGSEL, 4, sel + 1).unwrap();
        io_apic.write(IOWIN, 4, entry.into_bits() >> 32).unwrap();
    };

    // Out-of-range pin is ignored.
    io_apic.service_pin(NUM_PINS).unwrap();

    // Masked pin does not emit an MSI.
    let mut masked = RedirectEntry::new();
    masked.set_vector(0x30);
    masked.set_masked(true);
    write_entry(1, masked);
    io_apic.service_pin(1).unwrap();

    // Logical destination mode is ignored.
    let mut logical = RedirectEntry::new();
    logical.set_vector(0x31);
    logical.set_dest_mode(DestinationMode::LOGICAL);
    write_entry(2, logical);
    io_apic.service_pin(2).unwrap();

    // Level-triggered mode is ignored.
    let mut level = RedirectEntry::new();
    level.set_vector(0x32);
    level.set_trigger_mode(TriggerMode::LEVEL);
    write_entry(3, level);
    io_apic.service_pin(3).unwrap();
    assert!(messages.lock().is_empty());

    // Extended destination ID + non-fixed delivery mode encode into MSI addr/data.
    let mut ext = RedirectEntry::new();
    ext.set_vector(0x45);
    ext.set_delivery_mode(DeliveryMode::LOW_PRIORITY);
    ext.set_dest_id(0x03);
    ext.set_virt_dest_id_hi(0x05);
    write_entry(5, ext);
    io_apic.service_pin(5).unwrap();
    // addr = 0xfee0_0000 | (0x03 << 12) | (0x05 << 5) = 0xfee0_30a0
    // data = (1 << 8) | 0x45 = 0x145
    assert_matches!(messages.lock().as_slice(), [(0xfee0_30a0, 0x145)]);

    // Underlying MSI failure propagates.
    let failing = IoApic::new(TestMsiSender {
        fail_mode: Some(ErrorKind::BrokenPipe),
        ..Default::default()
    });
    enable_pin(&failing, 4, 0x24, 1);
    assert!(failing.service_pin(4).is_err());
}
