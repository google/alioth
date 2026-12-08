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

use std::arch::x86_64::CpuidResult;
use std::collections::HashMap;

use libc::E2BIG;
use zerocopy::FromZeros;

use crate::arch::cpuid::CpuidIn;
use crate::arch::tdx::TdAttr;
use crate::hv::kvm::vm::KvmVm;
use crate::hv::kvm::x86_64::tdx::tdx_op;
use crate::hv::{Error, Result};
use crate::sys::kvm::{KvmCap, KvmCpuid2Flag, KvmCpuidEntry2, KvmHypercall};
use crate::sys::tdx::{KvmTdxCapabilities, KvmTdxCmdId, KvmTdxInitVm};

impl KvmVm {
    pub fn tdx_init(&self) -> Result<()> {
        let map_gpa_range = 1 << KvmHypercall::MAP_GPA_RANGE.raw();
        self.vm.enable_cap(KvmCap::EXIT_HYPERCALL, map_gpa_range)?;
        self.vm.enable_cap(KvmCap::X86_APIC_BUS_CYCLES_NS, 40)?;
        Ok(())
    }

    fn tdx_get_capabilities(&self) -> Result<Box<KvmTdxCapabilities>> {
        let mut nent = 64;
        loop {
            let mut caps = KvmTdxCapabilities::new_box_zeroed_with_elems(nent).unwrap();
            caps.cpuid.nent = nent as u32;
            match tdx_op(&self.vm.fd, KvmTdxCmdId::CAPABILITIES, 0, Some(&mut *caps)) {
                Ok(()) => return Ok(caps),
                Err(Error::MemEncrypt { error, .. })
                    if error.raw_os_error() == Some(E2BIG) && nent < (1 << 16) =>
                {
                    nent *= 2;
                }
                Err(e) => return Err(e),
            }
        }
    }

    pub fn tdx_init_vm(&self, attr: TdAttr, cpuids: &HashMap<CpuidIn, CpuidResult>) -> Result<()> {
        let caps = self.tdx_get_capabilities()?;
        let convert = |e: &KvmCpuidEntry2| {
            let (mut in_, out) = From::from(*e);
            // Work around the missing SIGNIFICANT_INDEX flag in KVM_TDX_CAPABILITIES
            // (https://lore.kernel.org/all/20260223214336.722463-1-changyuanl@google.com/).
            // Until this is fixed upstream, explicitly retain the index value from the
            // KvmCpuidEntry2 struct.
            in_.index = Some(e.index);
            (in_, out)
        };
        let caps_cpuid = caps.cpuid.entries.iter().take(caps.cpuid.nent as usize);
        let caps_cpuid: HashMap<_, _> = caps_cpuid.map(convert).collect();
        let entries: Vec<_> = cpuids
            .iter()
            .filter_map(|(in_, out)| {
                let cap_cpuid_in = CpuidIn {
                    func: in_.func,
                    // Fall back to index 0 to work around the missing SIGNIFICANT_INDEX
                    // flag in KVM_TDX_CAPABILITIES.
                    index: in_.index.or(Some(0)),
                };
                let cap_out = caps_cpuid.get(&cap_cpuid_in)?;
                Some(KvmCpuidEntry2 {
                    function: in_.func,
                    index: in_.index.unwrap_or(0),
                    flags: if in_.index.is_some() {
                        KvmCpuid2Flag::SIGNIFCANT_INDEX
                    } else {
                        KvmCpuid2Flag::empty()
                    },
                    eax: out.eax & cap_out.eax,
                    ebx: out.ebx & cap_out.ebx,
                    ecx: out.ecx & cap_out.ecx,
                    edx: out.edx & cap_out.edx,
                    padding: [0; 3],
                })
            })
            .collect();

        let mut init = KvmTdxInitVm::new_box_zeroed_with_elems(entries.len()).unwrap();
        init.attributes = attr;
        init.cpuid.nent = entries.len() as u32;
        init.cpuid.entries.copy_from_slice(&entries);

        tdx_op(&self.vm.fd, KvmTdxCmdId::INIT_VM, 0, Some(&mut *init))?;
        Ok(())
    }

    pub fn tdx_finalize_vm(&self) -> Result<()> {
        tdx_op::<()>(&self.vm.fd, KvmTdxCmdId::FINALIZE_VM, 0, None)
    }
}
