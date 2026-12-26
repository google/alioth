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

use bitfields::bitfield;

use crate::{bitflags, consts};

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Reg {
    X0,
    X1,
    X2,
    X3,
    X4,
    X5,
    X6,
    X7,
    X8,
    X9,
    X10,
    X11,
    X12,
    X13,
    X14,
    X15,
    X16,
    X17,
    X18,
    X19,
    X20,
    X21,
    X22,
    X23,
    X24,
    X25,
    X26,
    X27,
    X28,
    X29,
    X30,
    Sp,
    Pc,
    Pstate,
}

pub const fn encode(op0: u16, op1: u16, crn: u16, crm: u16, op2: u16) -> u16 {
    (op0 << 14) | (op1 << 11) | (crn << 7) | (crm << 3) | op2
}

consts! {
    /// https://developer.arm.com/documentation/ddi0601/2020-12/Index-by-Encoding
    pub struct SReg(u16) {
        /// OS Lock Access Register
        /// https://developer.arm.com/documentation/ddi0601/latest/AArch64-Registers/OSLAR-EL1--OS-Lock-Access-Register
        OSLAR_EL1 = encode(2, 0, 1, 0, 4);
        /// OS Double Lock Register
        /// https://developer.arm.com/documentation/ddi0601/latest/AArch64-Registers/OSDLR-EL1--OS-Double-Lock-Register
        OSDLR_EL1 = encode(2, 0, 1, 3, 4);
        /// Multiprocessor Affinity Register
        MPIDR_EL1 = encode(3, 0, 0, 0, 5);
        /// System Control Register
        /// https://developer.arm.com/documentation/ddi0601/latest/AArch64-Registers/SCTLR-EL1--System-Control-Register--EL1-
        SCTLR_EL1 = encode(3, 0, 1, 0, 0);
        /// Stack Pointer (EL0)
        SP_EL0 = encode(3, 0, 4, 1, 0);
        /// Exception Syndrome Register (EL2)
        ESR_EL2 = encode(3, 4, 5, 2, 0);
    }
}

// https://developer.arm.com/documentation/den0024/a/ARMv8-Registers/Processor-state
bitflags! {
    pub struct Pstate(u32) {
        /// Negative condition flag.
        N = 1 << 31;
        /// Zero condition flag.
        Z = 1 << 30;
        /// Carry condition flag.
        C = 1 << 29;
        /// oVerflow condition flag.
        V = 1 << 28;
        /// Debug mask bit.
        /// Software Step bit.
        SS = 1 << 21;
        /// Illegal execution state bit.
        IL = 1 << 20;
        D = 1 << 9;
        /// SError mask bit.
        A = 1 << 8;
        /// IRQ mask bit.
        I = 1 << 7;
        /// FIQ mask bit.
        F = 1 << 6;
        M = 1 << 4;

        EL_BIT3 = 1 << 3;
        EL_BIT2 = 1 << 2;
        EL_H = 1 << 0;
    }
}

/// Exception Syndrome Register (EL2)
///
/// https://developer.arm.com/documentation/ddi0595/2020-12/AArch64-Registers/ESR-EL2--Exception-Syndrome-Register--EL2-
#[bitfield(u64)]
#[derive(PartialEq, Eq, Hash)]
pub struct EsrEl2 {
    #[bits(25)]
    pub iss: u32,
    pub il: bool,
    #[bits(6)]
    pub ec: EsrEl2Ec,
    #[bits(5)]
    pub iss2: u64,
    #[bits(27)]
    __: u32,
}

consts! {
    pub struct EsrEl2Ec(u8) {
        HVC_64 = 0x16;
        SYS_REG_64 = 0x18;
        INSTR_ABRT_LOWER = 0x20;
        DATA_ABORT_LOWER = 0x24;
    }
}

#[bitfield(u32)]
#[derive(PartialEq, Eq, Hash)]
pub struct EsrEl2DataAbort {
    #[bits(6)]
    pub dfsc: u32,
    pub wnr: bool,
    pub s1ptw: bool,
    pub cm: bool,
    pub ea: bool,
    pub fnv: bool,
    #[bits(2)]
    pub set: u32,
    pub vncr: bool,
    pub ar: bool,
    pub sf: bool,
    #[bits(5)]
    pub srt: u32,
    pub sse: bool,
    #[bits(2)]
    pub sas: u32,
    pub isv: bool,
    #[bits(7)]
    __: u8,
}

#[bitfield(u32)]
#[derive(PartialEq, Eq, Hash)]
pub struct EsrEl2SysReg {
    pub is_read: bool,
    #[bits(4)]
    pub crm: u16,
    #[bits(5)]
    pub rt: u32,
    #[bits(4)]
    pub crn: u16,
    #[bits(3)]
    pub op1: u16,
    #[bits(3)]
    pub op2: u16,
    #[bits(2)]
    pub op0: u16,
    #[bits(10)]
    __: u16,
}

#[bitfield(u64)]
#[derive(PartialEq, Eq, Hash)]
pub struct MpidrEl1 {
    pub aff0: u8,
    pub aff1: u8,
    pub aff2: u8,
    pub mt: bool,
    #[bits(5)]
    __: u8,
    pub u: bool,
    __: bool,
    pub aff3: u8,
    #[bits(24)]
    __: u32,
}
