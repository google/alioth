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

use std::num::NonZero;
use std::os::fd::OwnedFd;

use crate::hv::kvm::Result;
use crate::hv::kvm::device::KvmDevice;
use crate::hv::kvm::vm::KvmVm;
use crate::hv::{GicV2, GicV2m, GicV3, Its, Kvm, VmSpec};
use crate::sys::kvm::{
    KvmCap, KvmDevArmVgicCtrl, KvmDevArmVgicGrp, KvmDevType, KvmVgicAddrType,
    KvmVgicV3RedistRegion, KvmVmType,
};

pub fn translate_msi_addr(addr_lo: u32, addr_hi: u32) -> (u32, u32) {
    (addr_lo, addr_hi)
}

#[derive(Debug)]
pub struct KvmGicV2m;

impl GicV2m for KvmGicV2m {
    fn init(&self) -> Result<()> {
        unreachable!()
    }
}

#[derive(Debug)]
pub struct KvmGicV2 {
    dev: KvmDevice,
}

impl KvmGicV2 {
    pub fn new(vm: &KvmVm, distributor_base: u64, cpu_interface_base: u64) -> Result<Self> {
        let dev = KvmDevice::new(vm, KvmDevType::ARM_VGIC_V2)?;
        let gic = KvmGicV2 { dev };
        gic.dev.set_attr(
            KvmDevArmVgicGrp::ADDR.raw(),
            KvmVgicAddrType::DIST_V2.raw(),
            &distributor_base,
        )?;
        gic.dev.set_attr(
            KvmDevArmVgicGrp::ADDR.raw(),
            KvmVgicAddrType::CPU_V2.raw(),
            &cpu_interface_base,
        )?;
        Ok(gic)
    }
}

impl GicV2 for KvmGicV2 {
    fn init(&self) -> Result<()> {
        self.dev.set_attr(
            KvmDevArmVgicGrp::CTL.raw(),
            KvmDevArmVgicCtrl::INIT.raw(),
            &(),
        )?;
        Ok(())
    }

    fn get_dist_reg(&self, cpu_index: u32, offset: u16) -> Result<u32> {
        let attr = ((cpu_index as u64) << 32) | (offset as u64);
        let v = self.dev.get_attr(KvmDevArmVgicGrp::DIST_REGS.raw(), attr)?;
        Ok(v)
    }

    fn set_dist_reg(&self, cpu_index: u32, offset: u16, val: u32) -> Result<()> {
        let attr = ((cpu_index as u64) << 32) | (offset as u64);
        self.dev
            .set_attr(KvmDevArmVgicGrp::DIST_REGS.raw(), attr, &val)?;
        Ok(())
    }

    fn get_cpu_reg(&self, cpu_index: u32, offset: u16) -> Result<u32> {
        let attr = ((cpu_index as u64) << 32) | (offset as u64);
        let v = self.dev.get_attr(KvmDevArmVgicGrp::CPU_REGS.raw(), attr)?;
        Ok(v)
    }

    fn set_cpu_reg(&self, cpu_index: u32, offset: u16, val: u32) -> Result<()> {
        let attr = ((cpu_index as u64) << 32) | (offset as u64);
        self.dev
            .set_attr(KvmDevArmVgicGrp::CPU_REGS.raw(), attr, &val)?;
        Ok(())
    }

    fn get_num_irqs(&self) -> Result<u32> {
        let n = self.dev.get_attr(KvmDevArmVgicGrp::NR_IRQS.raw(), 0)?;
        Ok(n)
    }

    fn set_num_irqs(&self, val: u32) -> Result<()> {
        self.dev
            .set_attr(KvmDevArmVgicGrp::NR_IRQS.raw(), 0, &val)?;
        Ok(())
    }
}

#[derive(Debug)]
pub struct KvmGicV3 {
    dev: KvmDevice,
}

impl KvmGicV3 {
    pub fn new(
        vm: &KvmVm,
        distributor_base: u64,
        redistributor_base: u64,
        redistributor_count: u16,
    ) -> Result<Self> {
        let dev = KvmDevice::new(vm, KvmDevType::ARM_VGIC_V3)?;
        dev.set_attr(
            KvmDevArmVgicGrp::ADDR.raw(),
            KvmVgicAddrType::DIST_V3.raw(),
            &distributor_base,
        )?;
        let mut redist_region = KvmVgicV3RedistRegion::from_bits(redistributor_base);
        redist_region.set_count(redistributor_count as u64);
        dev.set_attr(
            KvmDevArmVgicGrp::ADDR.raw(),
            KvmVgicAddrType::REDIST_REGION_V3.raw(),
            &redist_region,
        )?;
        Ok(KvmGicV3 { dev })
    }
}

impl GicV3 for KvmGicV3 {
    fn init(&self) -> Result<()> {
        self.dev.set_attr(
            KvmDevArmVgicGrp::CTL.raw(),
            KvmDevArmVgicCtrl::INIT.raw(),
            &(),
        )?;
        Ok(())
    }
}

#[derive(Debug)]
pub struct KvmIts {
    dev: KvmDevice,
}

impl KvmIts {
    pub fn new(vm: &KvmVm, base: u64) -> Result<Self> {
        let dev = KvmDevice::new(vm, KvmDevType::ARM_ITS)?;
        dev.set_attr(
            KvmDevArmVgicGrp::ADDR.raw(),
            KvmVgicAddrType::ITS.raw(),
            &base,
        )?;
        Ok(KvmIts { dev })
    }
}

impl Its for KvmIts {
    fn init(&self) -> Result<()> {
        self.dev.set_attr(
            KvmDevArmVgicGrp::CTL.raw(),
            KvmDevArmVgicCtrl::INIT.raw(),
            &(),
        )?;
        Ok(())
    }
}

const DEFAULT_IPA_BITS: u8 = 40;
const MIN_IPA_BITS: i32 = 32;
const MAX_IPA_BITS: u8 = 48;

pub(crate) fn ipa_vm_type(max_ipa_bits: Option<i32>) -> (KvmVmType, u8) {
    match max_ipa_bits {
        Some(bits) if bits >= MIN_IPA_BITS => {
            let ipa_bits = u8::try_from(bits).unwrap_or(MAX_IPA_BITS).min(MAX_IPA_BITS);
            (KvmVmType(ipa_bits as u64), ipa_bits)
        }
        _ => (KvmVmType(0), DEFAULT_IPA_BITS),
    }
}

#[derive(Debug)]
pub struct VmArch {
    pub ipa_bits: u8,
}

impl VmArch {
    pub fn new(_kvm: &Kvm, _spec: &VmSpec, vm_type: KvmVmType) -> Result<Self> {
        let ipa_bits = if vm_type.0 != 0 {
            vm_type.0 as u8
        } else {
            DEFAULT_IPA_BITS
        };
        Ok(VmArch { ipa_bits })
    }
}

impl KvmVm {
    pub fn vm_type(kvm: &Kvm, _spec: &VmSpec) -> KvmVmType {
        let cap = kvm
            .check_extension(KvmCap::ARM_VM_IPA_SIZE)
            .ok()
            .map(NonZero::get);
        let (vm_type, ipa_bits) = ipa_vm_type(cap);
        log::debug!(
            "KVM ARM IPA width: {ipa_bits} bits (vm_type={:#x})",
            vm_type.0
        );
        vm_type
    }

    pub fn create_guest_memfd(_spec: &VmSpec, _fd: &OwnedFd) -> Result<Option<OwnedFd>> {
        Ok(None)
    }

    pub fn init(&self, _spec: &VmSpec) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
#[path = "vm_arm64_test.rs"]
mod tests;
