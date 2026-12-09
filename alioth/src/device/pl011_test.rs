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

use std::thread::sleep;
use std::time::{Duration, Instant};

use assert_matches::assert_matches;

use crate::arch::aarch64::layout::PL011_START;
use crate::device::Pause;
use crate::device::console::tests::TestConsole;
use crate::device::pl011::{
    Flag, Interrupt, Pl011, UART_CR, UART_DMACR, UART_DR, UART_ECR, UART_FBRD, UART_FR, UART_IBRD,
    UART_ICR, UART_IFLS, UART_ILPR, UART_IMSC, UART_LCR_H, UART_MIS, UART_PCELL_ID0,
    UART_PCELL_ID1, UART_PCELL_ID2, UART_PCELL_ID3, UART_PERIPH_ID0, UART_PERIPH_ID1,
    UART_PERIPH_ID2, UART_PERIPH_ID3, UART_RIS, UART_RSR,
};
use crate::hv::tests::TestIrqSender;
use crate::mem::emulated::{Action, Mmio};

fn fixture_pl011() -> Pl011<TestIrqSender, TestConsole> {
    let irq_sender = TestIrqSender::new();
    let console = TestConsole::new().unwrap();
    Pl011::new(PL011_START, irq_sender, console).unwrap()
}

#[test]
fn test_pl011_basic() {
    let pl011 = fixture_pl011();

    assert_eq!(pl011.size(), 0x1000);

    assert_matches!(pl011.read(UART_PERIPH_ID0, 4), Ok(0x11));
    assert_matches!(pl011.read(UART_PERIPH_ID1, 4), Ok(0x10));
    assert_matches!(pl011.read(UART_PERIPH_ID2, 4), Ok(0x14));
    assert_matches!(pl011.read(UART_PERIPH_ID3, 4), Ok(0x00));

    assert_matches!(pl011.read(UART_PCELL_ID0, 4), Ok(0x0d));
    assert_matches!(pl011.read(UART_PCELL_ID1, 4), Ok(0xf0));
    assert_matches!(pl011.read(UART_PCELL_ID2, 4), Ok(0x05));
    assert_matches!(pl011.read(UART_PCELL_ID3, 4), Ok(0xb1));
}

#[test]
fn test_pl011_rx_interrupt_disabled() {
    let pl011 = fixture_pl011();

    assert_matches!(pl011.write(UART_FR, 4, 0), Ok(_)); // ignored
    assert_matches!(
        pl011.read(UART_FR, 4),
        Ok(f) if Flag(f as u16).contains(Flag::RXFE | Flag::TXFE)
    );

    // No data is available in the UART_DR register
    assert_matches!(pl011.read(UART_DR, 4), Ok(0x00));

    // Write data to the console without enabling interrupts
    assert_matches!(pl011.write(UART_IMSC, 4, 0), Ok(_));
    {
        pl011.console.inbound.lock().extend([97, 98, 99]);
        pl011.console.notifier.lock().notify().unwrap();
    }
    let now = Instant::now();
    while !matches!(pl011.read(UART_DR, 4), Ok(97)) && now.elapsed() < Duration::from_secs(5) {
        sleep(Duration::from_millis(500));
    }
    assert_matches!(pl011.read(UART_DR, 4), Ok(98));
    assert_matches!(
        pl011.read(UART_FR, 4),
        Ok(f) if !Flag(f as u16).contains(Flag::RXFE)
    );
    assert_matches!(
        pl011.read(UART_RIS, 4),
        Ok(s) if Interrupt(s as u16).contains(Interrupt::RXRIS)
    );
    assert_matches!(pl011.read(UART_MIS, 4), Ok(0));
    assert_matches!(pl011.read(UART_DR, 4), Ok(99));
    assert_matches!(
        pl011.read(UART_FR, 4),
        Ok(f) if Flag(f as u16).contains(Flag::RXFE)
    );
    assert_matches!(
        pl011.read(UART_RIS, 4),
        Ok(s) if !Interrupt(s as u16).contains(Interrupt::RXRIS)
    );
}

#[test]
fn test_pl011_rx_interrupt_enabled() {
    let pl011 = fixture_pl011();

    assert_matches!(
        pl011.write(UART_IMSC, 4, Interrupt::RXRIS.bits() as u64),
        Ok(_)
    );
    {
        pl011.console.inbound.lock().push_back(100);
        pl011.console.notifier.lock().notify().unwrap();
    }
    {
        let mut count = pl011.irq_line.count.lock();
        if *count == 0 {
            let time_out = Duration::from_secs(5);
            let wait = pl011.irq_line.condvar.wait_for(&mut count, time_out);
            assert!(!wait.timed_out());
        }
        assert_eq!(*count, 1); // one interrupt should have been raised
    }
    assert_matches!(
        pl011.read(UART_RIS, 4),
        Ok(s) if Interrupt(s as u16).contains(Interrupt::RXRIS)
    );
    assert_matches!(
        pl011.read(UART_MIS, 4),
        Ok(s) if Interrupt(s as u16).contains(Interrupt::RXRIS)
    );
    assert_matches!(
        pl011.read(UART_FR, 4),
        Ok(s) if !Flag(s as u16).contains(Flag::RXFE)
    );
    assert_matches!(pl011.read(UART_DR, 4), Ok(100));
    assert_matches!(
        pl011.read(UART_FR, 4),
        Ok(f) if Flag(f as u16).contains(Flag::RXFE)
    );
    assert_matches!(
        pl011.read(UART_RIS, 4),
        Ok(s) if !Interrupt(s as u16).contains(Interrupt::RXRIS)
    );
    assert_matches!(
        pl011.read(UART_MIS, 4),
        Ok(s) if !Interrupt(s as u16).contains(Interrupt::RXRIS)
    );
}

#[test]
fn test_pl011_tx() {
    let pl011 = fixture_pl011();

    assert_matches!(pl011.write(UART_DR, 4, 0x11), Ok(_));
    assert_matches!(pl011.console.outbound.lock().pop_back(), Some(0x11));
}

#[test]
fn test_pl011_tx_interrupt_clear_and_config_registers() {
    let pl011 = fixture_pl011();
    assert_matches!(pl011.pause(), Ok(()));
    assert_matches!(pl011.resume(), Ok(()));

    // Enable TXRIS and verify IMSC readback.
    pl011
        .write(UART_IMSC, 4, Interrupt::TXRIS.bits() as u64)
        .unwrap();
    assert_eq!(
        pl011.read(UART_IMSC, 4).unwrap(),
        Interrupt::TXRIS.bits() as u64
    );

    // Transmitting sets TXRIS in RIS/MIS and raises the IRQ line.
    pl011.write(UART_DR, 4, b'Z' as u64).unwrap();
    assert_eq!(pl011.console.outbound.lock().pop_front(), Some(b'Z'));
    assert_eq!(*pl011.irq_line.count.lock(), 1);
    assert!(Interrupt(pl011.read(UART_RIS, 4).unwrap() as u16).contains(Interrupt::TXRIS));
    assert!(Interrupt(pl011.read(UART_MIS, 4).unwrap() as u16).contains(Interrupt::TXRIS));

    // Writes to read-only RIS/MIS are ignored; ICR clears TXRIS; reading WO ICR returns 0.
    pl011.write(UART_RIS, 4, 0).unwrap();
    pl011.write(UART_MIS, 4, 0).unwrap();
    assert!(Interrupt(pl011.read(UART_RIS, 4).unwrap() as u16).contains(Interrupt::TXRIS));
    assert_eq!(pl011.read(UART_ICR, 4).unwrap(), 0);
    pl011
        .write(UART_ICR, 4, Interrupt::TXRIS.bits() as u64)
        .unwrap();
    assert!(!Interrupt(pl011.read(UART_RIS, 4).unwrap() as u16).contains(Interrupt::TXRIS));
    assert_eq!(pl011.read(UART_MIS, 4).unwrap(), 0);

    // Multi-byte RX drain with RXRIS enabled keeps IRQ active until FIFO empties.
    pl011
        .write(UART_IMSC, 4, Interrupt::RXRIS.bits() as u64)
        .unwrap();
    {
        pl011.console.inbound.lock().extend(*b"xy");
        pl011.console.notifier.lock().notify().unwrap();
    }
    let start = Instant::now();
    while !Interrupt(pl011.read(UART_RIS, 4).unwrap() as u16).contains(Interrupt::RXRIS)
        && start.elapsed() < Duration::from_secs(5)
    {
        sleep(Duration::from_millis(10));
    }
    let irqs_before_read = *pl011.irq_line.count.lock();
    assert_eq!(pl011.read(UART_DR, 4).unwrap(), b'x' as u64);
    assert!(*pl011.irq_line.count.lock() > irqs_before_read);
    assert_eq!(pl011.read(UART_DR, 4).unwrap(), b'y' as u64);
    assert!(Flag(pl011.read(UART_FR, 4).unwrap() as u16).contains(Flag::RXFE));

    // Read/write configuration registers and ECR/RSR + unmapped offset.
    for (reg, val) in [
        (UART_ILPR, 0x12u64),
        (UART_IBRD, 0x34),
        (UART_FBRD, 0x05),
        (UART_LCR_H, 0x70),
        (UART_CR, 0x0301),
        (UART_IFLS, 0x12),
        (UART_DMACR, 0x03),
    ] {
        pl011.write(reg, 4, val).unwrap();
        assert_eq!(pl011.read(reg, 4).unwrap(), val);
    }
    pl011.write(UART_ECR, 4, 0xff).unwrap();
    assert_eq!(pl011.read(UART_RSR, 4).unwrap(), 0);
    assert_eq!(pl011.read(0x100, 4).unwrap(), 0);
    assert_matches!(pl011.write(0x100, 4, 0x1234), Ok(Action::None));
}
