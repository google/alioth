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

#[cfg(target_os = "macos")]
#[path = "hvf/hvf.rs"]
mod hvf;
#[cfg(target_os = "linux")]
#[path = "kvm/kvm.rs"]
mod kvm;

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::CpuidResult;
#[cfg(target_arch = "x86_64")]
use std::collections::HashMap;
use std::fmt::Debug;
use std::os::fd::AsFd;
use std::sync::Arc;
use std::thread::JoinHandle;

use serde::Deserialize;
use serde_aco::Help;
use snafu::{AsErrorSource, Snafu};

#[cfg(target_arch = "x86_64")]
use crate::arch::cpuid::CpuidIn;
#[cfg(target_arch = "x86_64")]
use crate::arch::msr::Msr;
#[cfg(target_arch = "x86_64")]
use crate::arch::reg::{DtReg, DtRegVal, SegReg, SegRegVal};
use crate::arch::reg::{Reg, SReg};
#[cfg(target_arch = "x86_64")]
use crate::arch::sev::{SevPolicy, SevStatus, SnpPageType, SnpPolicy};
#[cfg(target_arch = "x86_64")]
use crate::arch::tdx::TdAttr;
use crate::errors::{DebugTrace, trace_error};
use crate::sync::notifier::Notifier;

#[cfg(target_os = "macos")]
pub use self::hvf::Hvf;
#[cfg(target_os = "linux")]
pub use self::kvm::{Kvm, KvmError, KvmSpec};

#[trace_error]
#[derive(Snafu, DebugTrace)]
#[snafu(module, context(suffix(false)))]
pub enum Error {
    #[snafu(display("Failed to map hva {hva:#x} to gpa {gpa:#x}, size {size:#x}"))]
    GuestMap {
        hva: usize,
        gpa: u64,
        size: u64,
        error: std::io::Error,
    },
    #[snafu(display("Failed to unmap gpa {gpa:#x}, size {size:#x}"))]
    GuestUnmap {
        gpa: u64,
        size: u64,
        error: std::io::Error,
    },
    #[snafu(display("Hypervisor is missing capability: {cap}"))]
    Capability { cap: &'static str },
    #[snafu(display("Failed to setup signal handlers"))]
    SetupSignal { error: std::io::Error },
    #[snafu(display("Failed to create a VM"))]
    CreateVm { error: std::io::Error },
    #[snafu(display("Failed to create a VCPU"))]
    CreateVcpu { error: std::io::Error },
    #[snafu(display("Failed to create a device"))]
    CreateDevice { error: std::io::Error },
    #[snafu(display("Failed to configure VM parameters"))]
    SetVmParam { error: std::io::Error },
    #[snafu(display("Failed to configure VCPU registers"))]
    VcpuReg { error: std::io::Error },
    #[snafu(display("Failed to configure the guest CPUID"))]
    GuestCpuid { error: std::io::Error },
    #[cfg(target_arch = "x86_64")]
    #[snafu(display("Failed to configure guest MSRs"))]
    GuestMsr { error: std::io::Error },
    #[cfg(target_arch = "x86_64")]
    #[snafu(display("Failed to set MSR {index:#x}"))]
    SetMsr { index: u32 },
    #[cfg(target_arch = "x86_64")]
    #[snafu(display("Failed to configure guest XSAVE"))]
    GuestXsave { error: std::io::Error },
    #[cfg(target_arch = "x86_64")]
    #[snafu(display("Failed to configure guest local APIC"))]
    GuestLapic { error: std::io::Error },
    #[snafu(display("Failed to configure memory encryption"))]
    MemEncrypt { error: std::io::Error },
    #[snafu(display("Failed to configure an IrqFd"))]
    IrqFd { error: std::io::Error },
    #[snafu(display("Failed to configure a Notifier"))]
    Notifier { error: std::io::Error },
    #[snafu(display("Failed to create an IrqSender for pin {pin}"))]
    CreateIrq { pin: u8, error: std::io::Error },
    #[snafu(display("Failed to send an interrupt"))]
    SendInterrupt { error: std::io::Error },
    #[snafu(display("Failed to run a VCPU"))]
    RunVcpu { error: std::io::Error },
    #[snafu(display("Failed to stop a VCPU"))]
    StopVcpu { error: std::io::Error },
    #[snafu(display("Failed to handle VM exit: {msg}"))]
    VmExit { msg: String },
    #[snafu(display("Broken channel"))]
    BrokenChannel,
    #[cfg(target_os = "linux")]
    #[snafu(display("KVM internal error"), context(false))]
    KvmErr { source: Box<KvmError> },
    #[cfg(target_arch = "x86_64")]
    #[snafu(display("SEV command error code {code:#x?}"))]
    SevErr { code: SevStatus },
    #[cfg(target_arch = "x86_64")]
    #[snafu(display("TDX command error code {code:#x?}"))]
    TdxErr { code: u64 },
}

impl From<flume::RecvError> for Error {
    fn from(error: flume::RecvError) -> Self {
        let source = error.as_error_source();
        Error::BrokenChannel {
            _location: snafu::GenerateImplicitData::generate_with_source(source),
        }
    }
}

impl<T: 'static> From<flume::SendError<T>> for Error {
    fn from(error: flume::SendError<T>) -> Self {
        let source = error.as_error_source();
        Error::BrokenChannel {
            _location: snafu::GenerateImplicitData::generate_with_source(source),
        }
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, Deserialize, Clone, Help)]
#[cfg_attr(target_os = "macos", derive(Default))]
pub enum HvSpec {
    /// KVM backed by the Linux kernel.
    #[cfg(target_os = "linux")]
    #[serde(alias = "kvm")]
    Kvm(KvmSpec),
    /// macOS Hypervisor Framework.
    #[cfg(target_os = "macos")]
    #[default]
    #[serde(alias = "hvf")]
    Hvf,
}

#[cfg(target_os = "linux")]
impl Default for HvSpec {
    fn default() -> Self {
        HvSpec::Kvm(KvmSpec::default())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemMapOption {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
    pub log_dirty: bool,
}

impl Default for MemMapOption {
    fn default() -> Self {
        Self {
            read: true,
            write: true,
            exec: true,
            log_dirty: false,
        }
    }
}

pub trait Vcpu {
    #[cfg(target_arch = "aarch64")]
    fn reset(&mut self, is_bsp: bool) -> Result<()>;

    fn get_reg(&self, reg: Reg) -> Result<u64, Error>;
    fn set_regs(&mut self, vals: &[(Reg, u64)]) -> Result<(), Error>;

    #[cfg(target_arch = "x86_64")]
    fn get_seg_reg(&self, reg: SegReg) -> Result<SegRegVal, Error>;

    #[cfg(target_arch = "x86_64")]
    fn get_dt_reg(&self, reg: DtReg) -> Result<DtRegVal, Error>;

    fn get_sreg(&self, reg: SReg) -> Result<u64, Error>;

    #[cfg(target_arch = "x86_64")]
    fn set_sregs(
        &mut self,
        sregs: &[(SReg, u64)],
        seg_regs: &[(SegReg, SegRegVal)],
        dt_regs: &[(DtReg, DtRegVal)],
    ) -> Result<(), Error>;

    #[cfg(target_arch = "aarch64")]
    fn set_sregs(&mut self, sregs: &[(SReg, u64)]) -> Result<(), Error>;

    fn run(&mut self, entry: VmEntry) -> Result<VmExit, Error>;

    #[cfg(target_arch = "x86_64")]
    fn set_cpuids(&mut self, cpuids: HashMap<CpuidIn, CpuidResult>) -> Result<(), Error>;

    #[cfg(target_arch = "x86_64")]
    fn set_msrs(&mut self, msrs: &[(Msr, u64)]) -> Result<()>;

    #[cfg(target_arch = "x86_64")]
    fn get_xsave(&self, xsave: &mut [u32; 1024]) -> Result<()>;
    #[cfg(target_arch = "x86_64")]
    fn set_xsave(&mut self, xsave: &[u32; 1024]) -> Result<()>;

    #[cfg(target_arch = "x86_64")]
    fn get_lapic(&self, lapic: &mut [u32; 256]) -> Result<()>;
    #[cfg(target_arch = "x86_64")]
    fn set_lapic(&mut self, lapic: &[u32; 256]) -> Result<()>;

    fn dump(&self) -> Result<(), Error>;

    #[cfg(target_arch = "aarch64")]
    fn advance_pc(&mut self) -> Result<()> {
        let pc = self.get_reg(Reg::Pc)?;
        self.set_regs(&[(Reg::Pc, pc + 4)])
    }

    #[cfg(target_arch = "x86_64")]
    fn tdx_init_vcpu(&self, hob: u64) -> Result<()>;

    #[cfg(target_arch = "x86_64")]
    fn tdx_init_mem_region(&self, data: &[u8], gpa: u64, measure: bool) -> Result<()>;
}

pub trait IrqSender: Debug + Send + Sync + 'static {
    fn send(&self) -> Result<(), Error>;
}

impl<T> IrqSender for Arc<T>
where
    T: IrqSender,
{
    fn send(&self) -> Result<(), Error> {
        IrqSender::send(self.as_ref())
    }
}

pub trait MsiSender: Debug + Send + Sync + 'static {
    type IrqFd: IrqFd;
    fn send(&self, addr: u64, data: u32) -> Result<()>;
    fn create_irqfd(&self) -> Result<Self::IrqFd>;
}

pub trait NotifierRegistry: Debug + Send + Sync + Clone + 'static {
    fn register(&self, notifier: &Notifier, gpa: u64, len: u8, data: Option<u64>) -> Result<()>;
    /// Undoes a [`NotifierRegistry::register()`] call. The parameters must
    /// match the ones the notifier was registered with, since the same
    /// notifier can be registered at multiple addresses.
    fn deregister(&self, notifier: &Notifier, gpa: u64, len: u8, data: Option<u64>) -> Result<()>;
}

pub trait IrqFd: Debug + Send + Sync + AsFd + 'static {
    fn set_addr_lo(&self, val: u32) -> Result<()>;
    fn get_addr_lo(&self) -> u32;
    fn set_addr_hi(&self, val: u32) -> Result<()>;
    fn get_addr_hi(&self) -> u32;
    fn set_data(&self, val: u32) -> Result<()>;
    fn get_data(&self) -> u32;
    fn set_masked(&self, val: bool) -> Result<bool>;
    fn get_masked(&self) -> bool;
}

#[cfg(target_arch = "aarch64")]
pub trait GicV2: Debug + Send + Sync + 'static {
    fn init(&self) -> Result<()>;
    fn get_dist_reg(&self, cpu_index: u32, offset: u16) -> Result<u32>;
    fn set_dist_reg(&self, cpu_index: u32, offset: u16, val: u32) -> Result<()>;
    fn get_cpu_reg(&self, cpu_index: u32, offset: u16) -> Result<u32>;
    fn set_cpu_reg(&self, cpu_index: u32, offset: u16, val: u32) -> Result<()>;
    fn get_num_irqs(&self) -> Result<u32>;
    fn set_num_irqs(&self, val: u32) -> Result<()>;
}

#[cfg(target_arch = "aarch64")]
pub trait GicV2m: Debug + Send + Sync + 'static {
    fn init(&self) -> Result<()>;
}

#[cfg(target_arch = "aarch64")]
pub trait GicV3: Debug + Send + Sync + 'static {
    fn init(&self) -> Result<()>;
}

#[cfg(target_arch = "aarch64")]
pub trait Its: Debug + Send + Sync + 'static {
    fn init(&self) -> Result<()>;
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Help)]
pub enum CocoSpec {
    /// Enable AMD SEV or SEV-ES.
    #[cfg(target_arch = "x86_64")]
    #[serde(alias = "sev")]
    AmdSev {
        /// SEV policy, 0x1 for SEV, 0x5 for SEV-ES.
        /// SEV API Ver 0.24, Rev 3.24, Ch.2, Table 2.
        policy: SevPolicy,
    },
    /// Enable AMD SEV-SNP.
    #[cfg(target_arch = "x86_64")]
    #[serde(alias = "snp", alias = "sev-snp")]
    AmdSnp {
        /// SEV-SNP policy, e.g. 0x30000.
        /// SNP Firmware ABI Spec, Rev 1.55, Sec.4.3, Table 9.
        policy: SnpPolicy,
    },
    /// Enable Intel TDX.
    #[cfg(target_arch = "x86_64")]
    #[serde(alias = "tdx")]
    IntelTdx {
        /// TD attribute,
        /// Intel TDX Module ABI Spec, Sec.3.4.1, Table 3.22.
        attr: TdAttr,
    },
}

#[derive(Debug)]
pub struct VmSpec {
    pub coco: Option<CocoSpec>,
}

pub trait Vm: Debug + Send + Sync + 'static {
    type Vcpu: Vcpu;
    type IrqSender: IrqSender + Send + Sync;
    type MsiSender: MsiSender;
    type NotifierRegistry: NotifierRegistry;
    fn create_vcpu(&self, index: u16, identity: u64) -> Result<Self::Vcpu, Error>;
    fn create_irq_sender(&self, pin: u8) -> Result<Self::IrqSender, Error>;
    fn create_msi_sender(
        &self,
        #[cfg(target_arch = "aarch64")] devid: u32,
    ) -> Result<Self::MsiSender>;
    fn create_notifier_registry(&self) -> Result<Self::NotifierRegistry>;
    fn stop_vcpu<T>(&self, identity: u64, handle: &JoinHandle<T>) -> Result<(), Error>;

    fn map(&self, gpa: u64, size: u64, hva: usize, option: MemMapOption) -> Result<(), Error>;

    fn unmap(&self, gpa: u64, size: u64) -> Result<(), Error>;

    fn register_encrypted_range(&self, _range: &[u8]) -> Result<()>;

    fn deregister_encrypted_range(&self, _range: &[u8]) -> Result<()>;

    fn mark_private_memory(&self, gpa: u64, size: u64, private: bool) -> Result<()>;

    #[cfg(target_arch = "x86_64")]
    fn sev_launch_start(&self, policy: SevPolicy) -> Result<()>;

    #[cfg(target_arch = "x86_64")]
    fn sev_launch_update_vmsa(&self) -> Result<()>;

    #[cfg(target_arch = "x86_64")]
    fn sev_launch_update_data(&self, range: &mut [u8]) -> Result<()>;

    #[cfg(target_arch = "x86_64")]
    fn sev_launch_measure(&self) -> Result<Vec<u8>>;

    #[cfg(target_arch = "x86_64")]
    fn sev_launch_finish(&self) -> Result<()>;

    #[cfg(target_arch = "x86_64")]
    fn snp_launch_start(&self, policy: SnpPolicy) -> Result<()>;

    #[cfg(target_arch = "x86_64")]
    fn snp_launch_update(&self, range: &mut [u8], gpa: u64, type_: SnpPageType) -> Result<()>;

    #[cfg(target_arch = "x86_64")]
    fn snp_launch_finish(&self) -> Result<()>;

    #[cfg(target_arch = "x86_64")]
    fn tdx_init_vm(&self, attr: TdAttr, cpuids: &HashMap<CpuidIn, CpuidResult>) -> Result<()>;

    #[cfg(target_arch = "x86_64")]
    fn tdx_finalize_vm(&self) -> Result<()>;

    #[cfg(target_arch = "aarch64")]
    fn ipa_bits(&self) -> u8;

    #[cfg(target_arch = "aarch64")]
    type GicV2: GicV2;
    #[cfg(target_arch = "aarch64")]
    fn create_gic_v2(&self, distributor_base: u64, cpu_interface_base: u64) -> Result<Self::GicV2>;

    #[cfg(target_arch = "aarch64")]
    type GicV3: GicV3;
    #[cfg(target_arch = "aarch64")]
    fn create_gic_v3(
        &self,
        distributor_base: u64,
        redistributor_base: u64,
        redistributor_count: u16,
    ) -> Result<Self::GicV3>;

    #[cfg(target_arch = "aarch64")]
    type GicV2m: GicV2m;
    #[cfg(target_arch = "aarch64")]
    fn create_gic_v2m(&self, base: u64) -> Result<Self::GicV2m>;

    #[cfg(target_arch = "aarch64")]
    type Its: Its;
    #[cfg(target_arch = "aarch64")]
    fn create_its(&self, base: u64) -> Result<Self::Its>;
}

pub trait Hypervisor {
    type Vm: Vm + Sync + Send + 'static;

    fn create_vm(&self, spec: &VmSpec) -> Result<Self::Vm, Error>;

    #[cfg(target_arch = "x86_64")]
    fn get_supported_cpuids(
        &self,
        coco: Option<&CocoSpec>,
    ) -> Result<HashMap<CpuidIn, CpuidResult>>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VmExit {
    #[cfg(target_arch = "x86_64")]
    Io {
        port: u16,
        write: Option<u32>,
        size: u8,
    },
    Mmio {
        addr: u64,
        write: Option<u64>,
        size: u8,
    },
    ConvertMemory {
        gpa: u64,
        size: u64,
        private: bool,
    },
    Shutdown,
    Reboot,
    Paused,
    Interrupted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VmEntry {
    None,
    Pause,
    Shutdown,
    Reboot,
    #[cfg(target_arch = "x86_64")]
    Io {
        data: Option<u32>,
    },
    Mmio {
        data: u64,
    },
}

#[cfg(test)]
#[path = "hv_test.rs"]
pub(crate) mod tests;
