// SPDX-License-Identifier: GPL-2.0
// Fast-path Ring-0 PIO/MMIO Virtio doorbell matcher (0 Wasm transitions).

use alloc::vec::Vec;

use vmm_core::host::{DoorbellSpec, HvError, HvResult, IoSpace};

use crate::kapi::{KernelSpinLock, LockClass};

pub struct DoorbellTable {
    entries: KernelSpinLock<Vec<DoorbellSpec>>,
}

impl DoorbellTable {
    pub fn new() -> HvResult<Self> {
        let entries = KernelSpinLock::new(LockClass::DoorbellEntries, Vec::new())
            .map_err(|_| HvError::NoMemory)?;
        Ok(Self { entries })
    }

    pub fn register(&self, spec: DoorbellSpec) -> HvResult<()> {
        let sp = spec.io_space()?;
        if !matches!(spec.size, 1 | 2 | 4 | 8) {
            return Err(HvError::InvalidParam);
        }
        let mut cap = 16usize;
        loop {
            let mut new_vec = Vec::new();
            new_vec
                .try_reserve_exact(cap)
                .map_err(|_| HvError::NoMemory)?;
            let old_vec = {
                let mut entries = self.entries.lock();
                let needed = entries.len() + 1;
                if new_vec.capacity() < needed {
                    cap = needed;
                    continue;
                }
                new_vec.extend_from_slice(&entries);
                let pos = new_vec.partition_point(|e| (e.space, e.addr) < (sp as u32, spec.addr));
                new_vec.insert(pos, spec);
                core::mem::replace(&mut *entries, new_vec)
            };
            drop(old_vec);
            return Ok(());
        }
    }

    pub fn unregister(&self, space: IoSpace, addr: u64, size: u8) -> HvResult<()> {
        let mut cap = 16usize;
        loop {
            let mut new_vec = Vec::new();
            new_vec
                .try_reserve_exact(cap)
                .map_err(|_| HvError::NoMemory)?;
            let old_vec = {
                let mut entries = self.entries.lock();
                let needed = entries.len();
                if new_vec.capacity() < needed {
                    cap = needed;
                    continue;
                }
                for &e in entries.iter() {
                    if !(e.space == (space as u32) && e.addr == addr && e.size == size) {
                        new_vec.push(e);
                    }
                }
                core::mem::replace(&mut *entries, new_vec)
            };
            drop(old_vec);
            return Ok(());
        }
    }

    pub fn match_pio(&self, port: u16, size: u8, val: u64) -> Option<(u32, u16)> {
        self.match_write(IoSpace::Pio, port as u64, size, Some(val))
    }

    pub fn match_write(
        &self,
        space: IoSpace,
        addr: u64,
        size: u8,
        val: Option<u64>,
    ) -> Option<(u32, u16)> {
        let entries = self.entries.lock();
        let idx = entries.partition_point(|e| (e.space, e.addr) < (space as u32, addr));
        let mask = match size {
            1 => 0xff,
            2 => 0xffff,
            4 => 0xffff_ffff,
            _ => u64::MAX,
        };
        for e in &entries[idx..] {
            if e.space != (space as u32) || e.addr != addr {
                break;
            }
            if e.size != size {
                continue;
            }
            match (e.datamatch_opt(), val) {
                (None, _) => return Some((e.dev_id, e.queue_idx)),
                (Some(expected), Some(actual)) if (actual & mask) == (expected & mask) => {
                    return Some((e.dev_id, e.queue_idx));
                }
                _ => {}
            }
        }
        None
    }
}
