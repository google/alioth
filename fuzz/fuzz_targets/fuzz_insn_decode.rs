#![no_main]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use libfuzzer_sys::fuzz_target;
use vmm_core::host::abi::{ARCH_X86_64, IRQCHIP_MSI_ONLY, VcpuCommPage};
use vmm_core::host::{
    DoorbellSpec, GpaMapFlags, HostCaps, HvArchFeature, HvArchHeader, HvError, HvResult, IoSpace,
    MemAllocFlags, MemObjId, RegEntry, VcpuConfig, VcpuId, VmmHostCore,
};
use vmm_core::hw::insn_decode::{emulate_arm64_mmio_syndrome, emulate_mmio_fault};
use vmm_core::mem::mmio::Mmio;
use vmm_core::mem::{AddrOpt, MemRegion, MemRegionType, Memory, Result as MemResult};

const MMIO_BASE: u64 = 0x8000_0000;
const RAM_SIZE: usize = 0x10_000;

struct FuzzHost {
    next_obj: AtomicU32,
    objs: Mutex<BTreeMap<MemObjId, Vec<u8>>>,
}

impl FuzzHost {
    fn new_arc() -> Arc<dyn VmmHostCore> {
        Arc::new(Self {
            next_obj: AtomicU32::new(1),
            objs: Mutex::new(BTreeMap::new()),
        })
    }
}

impl VmmHostCore for FuzzHost {
    fn caps(&self) -> HostCaps {
        HostCaps::DECODED_MMIO
    }

    fn arch_caps(
        &self,
        out_hdr: &mut HvArchHeader,
        _out_feats: &mut [HvArchFeature],
    ) -> HvResult<usize> {
        *out_hdr = HvArchHeader {
            guest_arch: ARCH_X86_64,
            max_gpa_bits: 48,
            irqchip_model: IRQCHIP_MSI_ONLY,
            _pad: 0,
            timer_freq_hz: 0,
            gic_dist_gpa: 0,
            gic_redist_gpa: 0,
            gic_its_gpa: 0,
        };
        Ok(0)
    }

    fn vcpu_configure(&self, _vcpu: VcpuId, _cfg: &VcpuConfig<'_>) -> HvResult<()> {
        Ok(())
    }
    fn vcpu_get_regs(&self, _vcpu: VcpuId, _regs: &mut [RegEntry]) -> HvResult<()> {
        Ok(())
    }
    fn vcpu_set_regs(&self, _vcpu: VcpuId, _regs: &[RegEntry]) -> HvResult<()> {
        Ok(())
    }
    fn vcpu_kick(&self, _vcpu: VcpuId) -> HvResult<()> {
        Ok(())
    }

    fn mem_alloc(&self, size: u64, _flags: MemAllocFlags) -> HvResult<MemObjId> {
        let id = self.next_obj.fetch_add(1, Ordering::Relaxed);
        self.objs
            .lock()
            .unwrap()
            .insert(id, vec![0u8; size as usize]);
        Ok(id)
    }

    fn mem_free(&self, obj: MemObjId) -> HvResult<()> {
        self.objs
            .lock()
            .unwrap()
            .remove(&obj)
            .map(|_| ())
            .ok_or(HvError::InvalidParam)
    }

    fn mem_read(&self, obj: MemObjId, offset: u64, dst: &mut [u8]) -> HvResult<()> {
        let objs = self.objs.lock().unwrap();
        let buf = objs.get(&obj).ok_or(HvError::InvalidParam)?;
        let start = offset as usize;
        let end = start.checked_add(dst.len()).ok_or(HvError::InvalidParam)?;
        if end > buf.len() {
            return Err(HvError::InvalidParam);
        }
        dst.copy_from_slice(&buf[start..end]);
        Ok(())
    }

    fn mem_write(&self, obj: MemObjId, offset: u64, src: &[u8]) -> HvResult<()> {
        let mut objs = self.objs.lock().unwrap();
        let buf = objs.get_mut(&obj).ok_or(HvError::InvalidParam)?;
        let start = offset as usize;
        let end = start.checked_add(src.len()).ok_or(HvError::InvalidParam)?;
        if end > buf.len() {
            return Err(HvError::InvalidParam);
        }
        buf[start..end].copy_from_slice(src);
        Ok(())
    }

    fn gpa_map(
        &self,
        _gpa: u64,
        _size: u64,
        _obj: MemObjId,
        _offset: u64,
        _flags: GpaMapFlags,
    ) -> HvResult<()> {
        Ok(())
    }

    fn gpa_unmap(&self, _gpa: u64, _size: u64) -> HvResult<()> {
        Ok(())
    }
    fn irq_inject_msi(&self, _source_id: u32, _addr: u64, _data: u32) -> HvResult<()> {
        Ok(())
    }
    fn irq_set_line(&self, _irq: u32, _level: bool) -> HvResult<()> {
        Ok(())
    }
    fn doorbell_register(&self, _spec: DoorbellSpec) -> HvResult<()> {
        Ok(())
    }
    fn doorbell_unregister(&self, _space: IoSpace, _addr: u64, _size: u8) -> HvResult<()> {
        Ok(())
    }
}

#[derive(Debug)]
struct FuzzMmio {
    buf: Mutex<[u8; 0x1000]>,
}

impl FuzzMmio {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            buf: Mutex::new([0u8; 0x1000]),
        })
    }
}

impl Mmio for FuzzMmio {
    fn size(&self) -> usize {
        0x1000
    }

    fn read(&self, offset: usize, size: u8) -> MemResult<u64> {
        let n = size as usize;
        assert!(n <= 8 && offset + n <= 0x1000);
        let buf = self.buf.lock().unwrap();
        let mut raw = [0u8; 8];
        raw[..n].copy_from_slice(&buf[offset..offset + n]);
        Ok(u64::from_le_bytes(raw))
    }

    fn write(&self, offset: usize, size: u8, val: u64) -> MemResult<()> {
        let n = size as usize;
        assert!(n <= 8 && offset + n <= 0x1000);
        let mut buf = self.buf.lock().unwrap();
        let raw = val.to_le_bytes();
        buf[offset..offset + n].copy_from_slice(&raw[..n]);
        Ok(())
    }
}

static FUZZ_MEM: OnceLock<Memory> = OnceLock::new();

fn fuzz_memory() -> &'static Memory {
    FUZZ_MEM.get_or_init(|| {
        let hv = FuzzHost::new_arc();
        let mem = Memory::new(hv);
        let ram = mem.alloc_anon_mem(RAM_SIZE as u64).unwrap();
        mem.add_region(
            AddrOpt::Fixed(0),
            Arc::new(MemRegion::with_mapped(ram, MemRegionType::Ram)),
        )
        .unwrap();
        mem.add_region(
            AddrOpt::Fixed(MMIO_BASE),
            Arc::new(MemRegion::with_emulated(
                FuzzMmio::new(),
                MemRegionType::Reserved,
            )),
        )
        .unwrap();
        mem
    })
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 24 {
        return;
    }

    let mem = fuzz_memory();
    let ram_bytes = &data[24..];
    if !ram_bytes.is_empty() {
        let copy_n = ram_bytes.len().min(RAM_SIZE);
        let _ = mem.ram_bus().lock_layout().write_exact_bytes(0, &ram_bytes[..copy_n]);
    }

    let flags = data[0];
    let insn_len = data[1];
    let mut insn_bytes = [0u8; 16];
    insn_bytes.copy_from_slice(&data[2..18]);

    let off = u16::from_le_bytes([data[18], data[19]]) as u64;
    let fault_gpa = MMIO_BASE + (off & 0x0ff0);
    let mut comm = VcpuCommPage::default();
    let x86 = comm.x86_mut();
    x86.rip = (off & 0x7ff0) as u64;
    x86.cr0 = if (flags & 1) != 0 { 0x8000_0001 } else { 0x1 };
    x86.cr3 = ((data[20] as u64) & 0x0f) << 12;
    x86.cr4 = if (flags & 2) != 0 { (1 << 5) | (1 << 12) } else { 1 << 5 };
    x86.efer = if (flags & 4) != 0 { (1 << 8) | (1 << 10) } else { 0 };
    x86.cs.access = match (flags >> 3) & 3 {
        0 => 0xa09b,
        1 => 0x409b,
        _ => 0x009b,
    };
    x86.cs.limit = 0xffff_ffff;
    for g in 0..16 {
        let b = data[2 + (g & 15)] as u64;
        x86.gprs[g] = MMIO_BASE | (b & 0x0ff0);
    }

    let fault_gva = if (flags & 0x20) != 0 {
        Some(MMIO_BASE + (off & 0x0ff0))
    } else {
        None
    };
    let is_write = (flags & 0x40) != 0;

    let _ = emulate_mmio_fault(
        mem,
        &mut comm,
        fault_gpa,
        fault_gva,
        is_write,
        insn_len,
        &insn_bytes,
    );

    if (flags & 0x80) != 0 {
        let syn = u32::from_le_bytes([data[20], data[21], data[22], data[23]]) as u64;
        let _ = emulate_arm64_mmio_syndrome(mem, &mut comm, fault_gpa, syn);
    }
});
