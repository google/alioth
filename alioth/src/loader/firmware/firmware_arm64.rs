// Copyright 2024 Google LLC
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

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;

use snafu::ResultExt;

use crate::arch::layout::{DEVICE_TREE_START, IO_START, PAGE_SIZE};
use crate::arch::reg::{Pstate, Reg};
use crate::loader::{InitState, Result, error};
use crate::mem::mapped::ArcMemPages;
use crate::mem::{self, MemRegion, MemRegionType, Memory};

pub fn load<P: AsRef<Path>>(memory: &Memory, path: P) -> Result<(InitState, ArcMemPages)> {
    let access_firmware = error::AccessFile {
        path: path.as_ref(),
    };
    let mut file = File::open(&path).context(access_firmware)?;
    let size = file.metadata().context(access_firmware)?.len();
    if size == 0 {
        return mem::error::ZeroSizedSlot.fail().context(error::AddMemSlot);
    }
    if size & (PAGE_SIZE - 1) != 0 {
        return error::SizeNotAligned { size }.fail();
    }
    if size > IO_START {
        return mem::error::ExceedsLimit { addr: 0u64, size }
            .fail()
            .context(error::AddMemSlot);
    }

    let mut rom =
        ArcMemPages::from_anonymous(size as usize, None, None).context(error::AddMemSlot)?;
    file.read_exact(rom.as_slice_mut())
        .context(access_firmware)?;

    let region = Arc::new(MemRegion::with_dev_mem(
        rom.clone(),
        MemRegionType::Reserved,
    ));
    memory.add_region(0, region).context(error::AddMemSlot)?;
    log::info!("firmware loaded at 0x0 - {:#x}", size - 1);

    let init = InitState {
        regs: vec![
            (Reg::X0, DEVICE_TREE_START),
            (Reg::X1, 0),
            (Reg::X2, 0),
            (Reg::X3, 0),
            (
                Reg::Pstate,
                (Pstate::D | Pstate::A | Pstate::I | Pstate::F | Pstate::EL_H | Pstate::EL_BIT2)
                    .bits() as u64,
            ),
            (Reg::Pc, 0),
        ],
        ..Default::default()
    };
    Ok((init, rom))
}

#[cfg(test)]
#[path = "firmware_arm64_test.rs"]
mod tests;
