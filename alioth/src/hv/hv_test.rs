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

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::CpuidResult;
#[cfg(target_arch = "x86_64")]
use std::collections::HashMap;
use std::io::{self, ErrorKind};
use std::os::fd::{AsFd, BorrowedFd};
use std::sync::Arc;
use std::thread::JoinHandle;

use parking_lot::{Condvar, Mutex, RwLock};
use snafu::ResultExt;

#[cfg(target_arch = "x86_64")]
use crate::arch::cpuid::{Cpuid7Index0Ecx, CpuidExt1Edx, CpuidExt8Eax, CpuidIn};
#[cfg(target_arch = "x86_64")]
use crate::arch::msr::Msr;
#[cfg(target_arch = "x86_64")]
use crate::arch::reg::{DtReg, DtRegVal, SegReg, SegRegVal};
use crate::arch::reg::{Reg, SReg};
#[cfg(target_arch = "x86_64")]
use crate::arch::sev::{SevPolicy, SnpPageType, SnpPolicy};
#[cfg(target_arch = "x86_64")]
use crate::arch::tdx::TdAttr;
#[cfg(target_arch = "x86_64")]
use crate::hv::CocoSpec;
#[cfg(target_arch = "aarch64")]
use crate::hv::{GicV2, GicV2m, GicV3, Its};
use crate::hv::{
    Hypervisor, IrqFd, IrqSender, MemMapOption, MsiSender, Result, Vcpu, Vm, VmEntry, VmExit,
    VmSpec, error,
};
use crate::sync::notifier::Notifier;

#[derive(Debug)]
struct TestIrqFdInner {
    addr_hi: u32,
    addr_lo: u32,
    data: u32,
    masked: bool,
}

impl Default for TestIrqFdInner {
    fn default() -> Self {
        Self {
            addr_hi: 0,
            addr_lo: 0,
            data: 0,
            masked: true,
        }
    }
}

#[derive(Debug, Default)]
pub struct TestIrqFd {
    inner: RwLock<TestIrqFdInner>,
}

impl IrqFd for TestIrqFd {
    fn get_addr_hi(&self) -> u32 {
        self.inner.read().addr_hi
    }

    fn get_addr_lo(&self) -> u32 {
        self.inner.read().addr_lo
    }

    fn get_data(&self) -> u32 {
        self.inner.read().data
    }

    fn get_masked(&self) -> bool {
        self.inner.read().masked
    }

    fn set_addr_hi(&self, val: u32) -> Result<()> {
        self.inner.write().addr_hi = val;
        Ok(())
    }

    fn set_addr_lo(&self, val: u32) -> Result<()> {
        self.inner.write().addr_lo = val;
        Ok(())
    }

    fn set_data(&self, val: u32) -> Result<()> {
        self.inner.write().data = val;
        Ok(())
    }

    fn set_masked(&self, val: bool) -> Result<bool> {
        let masked = &mut self.inner.write().masked;
        let changed = *masked != val;
        log::debug!("val: {}, masked: {}, changed: {}", val, *masked, changed);
        *masked = val;
        Ok(changed)
    }
}

impl AsFd for TestIrqFd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        unsafe { BorrowedFd::borrow_raw(0) }
    }
}

#[derive(Debug)]
pub struct TestIrqSender {
    pub count: Mutex<u8>,
    pub condvar: Condvar,
}

impl TestIrqSender {
    pub fn new() -> Self {
        Self {
            count: Mutex::new(0),
            condvar: Condvar::new(),
        }
    }
}

impl IrqSender for TestIrqSender {
    fn send(&self) -> Result<()> {
        let mut count = self.count.lock();
        *count += 1;
        self.condvar.notify_one();
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct TestMsiSender {
    pub messages: Arc<Mutex<Vec<(u64, u32)>>>,
    pub fail_mode: Option<ErrorKind>,
}

impl MsiSender for TestMsiSender {
    type IrqFd = TestIrqFd;

    fn send(&self, addr: u64, data: u32) -> Result<()> {
        if let Some(kind) = self.fail_mode {
            return Err(io::Error::from(kind)).context(error::SendInterrupt);
        }
        self.messages.lock().push((addr, data));
        Ok(())
    }

    fn create_irqfd(&self) -> Result<Self::IrqFd> {
        if let Some(kind) = self.fail_mode {
            return Err(io::Error::from(kind)).context(error::IrqFd);
        }
        Ok(TestIrqFd::default())
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct RegisteredAddr {
    pub gpa: u64,
    pub len: u8,
    pub data: Option<u64>,
}

#[derive(Debug, Default, Clone)]
pub struct TestNotifierRegistry {
    pub registered: Arc<Mutex<Vec<RegisteredAddr>>>,
    pub deregistered: Arc<Mutex<Vec<RegisteredAddr>>>,
}

impl super::NotifierRegistry for TestNotifierRegistry {
    fn register(&self, _notifier: &Notifier, gpa: u64, len: u8, data: Option<u64>) -> Result<()> {
        self.registered
            .lock()
            .push(RegisteredAddr { gpa, len, data });
        Ok(())
    }

    fn deregister(&self, _notifier: &Notifier, gpa: u64, len: u8, data: Option<u64>) -> Result<()> {
        self.deregistered
            .lock()
            .push(RegisteredAddr { gpa, len, data });
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct TestVcpu;

impl Vcpu for TestVcpu {
    #[cfg(target_arch = "aarch64")]
    fn reset(&mut self, _is_bsp: bool) -> Result<()> {
        Ok(())
    }

    fn get_reg(&self, _reg: Reg) -> Result<u64> {
        Ok(0)
    }

    fn set_regs(&mut self, _vals: &[(Reg, u64)]) -> Result<()> {
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn get_seg_reg(&self, _reg: SegReg) -> Result<SegRegVal> {
        Ok(SegRegVal::default())
    }

    #[cfg(target_arch = "x86_64")]
    fn get_dt_reg(&self, _reg: DtReg) -> Result<DtRegVal> {
        Ok(DtRegVal::default())
    }

    fn get_sreg(&self, _reg: SReg) -> Result<u64> {
        Ok(0)
    }

    #[cfg(target_arch = "x86_64")]
    fn set_sregs(
        &mut self,
        _sregs: &[(SReg, u64)],
        _seg_regs: &[(SegReg, SegRegVal)],
        _dt_regs: &[(DtReg, DtRegVal)],
    ) -> Result<()> {
        Ok(())
    }

    #[cfg(target_arch = "aarch64")]
    fn set_sregs(&mut self, _sregs: &[(SReg, u64)]) -> Result<()> {
        Ok(())
    }

    fn run(&mut self, _entry: VmEntry) -> Result<VmExit> {
        Ok(VmExit::Shutdown)
    }

    #[cfg(target_arch = "x86_64")]
    fn set_cpuids(&mut self, _cpuids: HashMap<CpuidIn, CpuidResult>) -> Result<()> {
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn set_msrs(&mut self, _msrs: &[(Msr, u64)]) -> Result<()> {
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn get_xsave(&self, _xsave: &mut [u32; 1024]) -> Result<()> {
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn set_xsave(&mut self, _xsave: &[u32; 1024]) -> Result<()> {
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn get_lapic(&self, _lapic: &mut [u32; 256]) -> Result<()> {
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn set_lapic(&mut self, _lapic: &[u32; 256]) -> Result<()> {
        Ok(())
    }

    fn dump(&self) -> Result<()> {
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn tdx_init_vcpu(&self, _hob: u64) -> Result<()> {
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn tdx_init_mem_region(&self, _data: &[u8], _gpa: u64, _measure: bool) -> Result<()> {
        Ok(())
    }
}

#[cfg(target_arch = "aarch64")]
#[derive(Debug, Default)]
pub struct TestGic;

#[cfg(target_arch = "aarch64")]
impl GicV2 for TestGic {
    fn init(&self) -> Result<()> {
        Ok(())
    }

    fn get_dist_reg(&self, _cpu_index: u32, _offset: u16) -> Result<u32> {
        Ok(0)
    }

    fn set_dist_reg(&self, _cpu_index: u32, _offset: u16, _val: u32) -> Result<()> {
        Ok(())
    }

    fn get_cpu_reg(&self, _cpu_index: u32, _offset: u16) -> Result<u32> {
        Ok(0)
    }

    fn set_cpu_reg(&self, _cpu_index: u32, _offset: u16, _val: u32) -> Result<()> {
        Ok(())
    }

    fn get_num_irqs(&self) -> Result<u32> {
        Ok(0)
    }

    fn set_num_irqs(&self, _val: u32) -> Result<()> {
        Ok(())
    }
}

#[cfg(target_arch = "aarch64")]
impl GicV2m for TestGic {
    fn init(&self) -> Result<()> {
        Ok(())
    }
}

#[cfg(target_arch = "aarch64")]
impl GicV3 for TestGic {
    fn init(&self) -> Result<()> {
        Ok(())
    }
}

#[cfg(target_arch = "aarch64")]
impl Its for TestGic {
    fn init(&self) -> Result<()> {
        Ok(())
    }
}

#[derive(Debug)]
pub struct TestVm {
    pub private_marks: Mutex<Vec<(u64, u64, bool)>>,
    #[cfg(target_arch = "aarch64")]
    pub gic_v3: bool,
    #[cfg(target_arch = "aarch64")]
    pub its: bool,
    #[cfg(target_arch = "aarch64")]
    pub v2m: bool,
    #[cfg(target_arch = "aarch64")]
    pub ipa_bits: u8,
}

impl Default for TestVm {
    fn default() -> Self {
        Self {
            private_marks: Mutex::new(Vec::new()),
            #[cfg(target_arch = "aarch64")]
            gic_v3: true,
            #[cfg(target_arch = "aarch64")]
            its: true,
            #[cfg(target_arch = "aarch64")]
            v2m: true,
            #[cfg(target_arch = "aarch64")]
            ipa_bits: 40,
        }
    }
}

#[derive(Debug)]
pub struct TestHv {
    #[cfg(target_arch = "x86_64")]
    pub cpuids: HashMap<CpuidIn, CpuidResult>,
    #[cfg(target_arch = "aarch64")]
    pub gic_v3: bool,
    #[cfg(target_arch = "aarch64")]
    pub its: bool,
    #[cfg(target_arch = "aarch64")]
    pub v2m: bool,
    #[cfg(target_arch = "aarch64")]
    pub ipa_bits: u8,
}

impl Default for TestHv {
    fn default() -> Self {
        #[cfg(target_arch = "x86_64")]
        let cpuids = {
            let mut m = HashMap::new();
            m.insert(
                CpuidIn {
                    func: 0,
                    index: None,
                },
                CpuidResult {
                    eax: 0x1f,
                    ebx: u32::from_le_bytes(*b"Genu"),
                    ecx: u32::from_le_bytes(*b"ntel"),
                    edx: u32::from_le_bytes(*b"ineI"),
                },
            );
            m.insert(
                CpuidIn {
                    func: 1,
                    index: None,
                },
                CpuidResult {
                    eax: 0,
                    ebx: 0,
                    ecx: 0,
                    edx: 0,
                },
            );
            m.insert(
                CpuidIn {
                    func: 0x7,
                    index: Some(0),
                },
                CpuidResult {
                    eax: 0,
                    ebx: 0,
                    ecx: Cpuid7Index0Ecx::LA57.bits(),
                    edx: 0,
                },
            );
            m.insert(
                CpuidIn {
                    func: 0x8000_0001,
                    index: None,
                },
                CpuidResult {
                    eax: 0,
                    ebx: 0,
                    ecx: 0,
                    edx: CpuidExt1Edx::PDPE1GB.bits(),
                },
            );
            m.insert(
                CpuidIn {
                    func: 0x8000_0008,
                    index: None,
                },
                CpuidResult {
                    eax: CpuidExt8Eax::from_fields(48, 48, 0).into_bits(),
                    ebx: 0,
                    ecx: 0,
                    edx: 0,
                },
            );
            m
        };
        Self {
            #[cfg(target_arch = "x86_64")]
            cpuids,
            #[cfg(target_arch = "aarch64")]
            gic_v3: true,
            #[cfg(target_arch = "aarch64")]
            its: true,
            #[cfg(target_arch = "aarch64")]
            v2m: true,
            #[cfg(target_arch = "aarch64")]
            ipa_bits: 40,
        }
    }
}

impl Hypervisor for TestHv {
    type Vm = TestVm;

    fn create_vm(&self, _spec: &VmSpec) -> Result<Self::Vm> {
        Ok(TestVm {
            private_marks: Mutex::new(Vec::new()),
            #[cfg(target_arch = "aarch64")]
            gic_v3: self.gic_v3,
            #[cfg(target_arch = "aarch64")]
            its: self.its,
            #[cfg(target_arch = "aarch64")]
            v2m: self.v2m,
            #[cfg(target_arch = "aarch64")]
            ipa_bits: self.ipa_bits,
        })
    }

    #[cfg(target_arch = "x86_64")]
    fn get_supported_cpuids(
        &self,
        _coco: Option<&CocoSpec>,
    ) -> Result<HashMap<CpuidIn, CpuidResult>> {
        Ok(self.cpuids.clone())
    }
}

impl Vm for TestVm {
    #[cfg(target_arch = "aarch64")]
    type GicV2 = TestGic;
    #[cfg(target_arch = "aarch64")]
    type GicV2m = TestGic;
    #[cfg(target_arch = "aarch64")]
    type GicV3 = TestGic;
    type IrqSender = TestIrqSender;
    #[cfg(target_arch = "aarch64")]
    type Its = TestGic;
    type MsiSender = TestMsiSender;
    type NotifierRegistry = TestNotifierRegistry;
    type Vcpu = TestVcpu;

    fn create_vcpu(&self, _index: u16, _identity: u64) -> Result<Self::Vcpu> {
        Ok(TestVcpu)
    }

    fn create_irq_sender(&self, _pin: u8) -> Result<Self::IrqSender> {
        Ok(TestIrqSender::new())
    }

    fn create_msi_sender(
        &self,
        #[cfg(target_arch = "aarch64")] _devid: u32,
    ) -> Result<Self::MsiSender> {
        Ok(TestMsiSender::default())
    }

    fn create_notifier_registry(&self) -> Result<Self::NotifierRegistry> {
        Ok(TestNotifierRegistry::default())
    }

    fn stop_vcpu<T>(&self, _identity: u64, _handle: &JoinHandle<T>) -> Result<()> {
        Ok(())
    }

    fn map(&self, _gpa: u64, _size: u64, _hva: usize, _option: MemMapOption) -> Result<()> {
        Ok(())
    }

    fn unmap(&self, _gpa: u64, _size: u64) -> Result<()> {
        Ok(())
    }

    fn register_encrypted_range(&self, _range: &[u8]) -> Result<()> {
        Ok(())
    }

    fn deregister_encrypted_range(&self, _range: &[u8]) -> Result<()> {
        Ok(())
    }

    fn mark_private_memory(&self, gpa: u64, size: u64, private: bool) -> Result<()> {
        self.private_marks.lock().push((gpa, size, private));
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn sev_launch_start(&self, _policy: SevPolicy) -> Result<()> {
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn sev_launch_update_vmsa(&self) -> Result<()> {
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn sev_launch_update_data(&self, _range: &mut [u8]) -> Result<()> {
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn sev_launch_measure(&self) -> Result<Vec<u8>> {
        Ok(vec![])
    }

    #[cfg(target_arch = "x86_64")]
    fn sev_launch_finish(&self) -> Result<()> {
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn snp_launch_start(&self, _policy: SnpPolicy) -> Result<()> {
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn snp_launch_update(&self, _range: &mut [u8], _gpa: u64, _type: SnpPageType) -> Result<()> {
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn snp_launch_finish(&self) -> Result<()> {
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn tdx_init_vm(&self, _attr: TdAttr, _cpuids: &HashMap<CpuidIn, CpuidResult>) -> Result<()> {
        Ok(())
    }

    #[cfg(target_arch = "x86_64")]
    fn tdx_finalize_vm(&self) -> Result<()> {
        Ok(())
    }

    #[cfg(target_arch = "aarch64")]
    fn ipa_bits(&self) -> u8 {
        self.ipa_bits
    }

    #[cfg(target_arch = "aarch64")]
    fn create_gic_v2(&self, _distributor_base: u64, _cpu_interface_base: u64) -> Result<TestGic> {
        Ok(TestGic)
    }

    #[cfg(target_arch = "aarch64")]
    fn create_gic_v3(
        &self,
        _distributor_base: u64,
        _redistributor_base: u64,
        _redistributor_count: u16,
    ) -> Result<TestGic> {
        if self.gic_v3 {
            Ok(TestGic)
        } else {
            error::Capability { cap: "gic_v3" }.fail()
        }
    }

    #[cfg(target_arch = "aarch64")]
    fn create_gic_v2m(&self, _base: u64) -> Result<TestGic> {
        if self.v2m {
            Ok(TestGic)
        } else {
            error::Capability { cap: "gic_v2m" }.fail()
        }
    }

    #[cfg(target_arch = "aarch64")]
    fn create_its(&self, _base: u64) -> Result<TestGic> {
        if self.its {
            Ok(TestGic)
        } else {
            error::Capability { cap: "its" }.fail()
        }
    }
}
