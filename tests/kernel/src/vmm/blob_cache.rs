// Ring-0 read-only single-flight VMM artifact cache (`SysObj::create_res1("vmm_cache:...")`).
// Caches immutable validated `vmm-io.cwasm` frames (mapped shared `RO`/`R+X` into Ring 3 with
// zero copies), Ring-0 `vmm-core.cwasm` modules, and guest boot payloads across concurrent VMs.

use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use moto_sys::caps::CAP_VMM;
use moto_sys::SysHandle;

use crate::mm::phys::{allocate_frame, Frame};
use crate::mm::slab::SlabArc;
use crate::mm::virt::{vmem_map_phys_pages_rw, vmem_unmap_phys_pages};
use crate::mm::{
    align_up, AllocationClass, AllocationFailure, PageType, PAGE_SIZE_SMALL, PAGE_SIZE_SMALL_LOG2,
    PAGING_DIRECT_MAP_OFFSET,
};
use crate::uspace::process::Thread;
use crate::uspace::SysObject;
use crate::util::SpinLock;

use super::host_impl::{MotorCoreBridge, MotorHvCore};
use super::wasm_runtime::MotorWasmRuntime;
use super::{parse_u64_arg, pin_user_range};

const MAX_IO_CWASM_ENTRIES: usize = 4;
const MAX_PAYLOAD_ENTRIES: usize = 4;
const MAX_PAYLOAD_TOTAL_BYTES: usize = 24 << 20;
const MAX_SINGLE_CWASM_BYTES: usize = 16 << 20;
const MAX_SINGLE_PAYLOAD_BYTES: usize = 24 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CacheKind {
    IoCwasm,
    CoreCwasm,
    Payload,
}

impl CacheKind {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "io_cwasm" => Some(Self::IoCwasm),
            "core_cwasm" => Some(Self::CoreCwasm),
            "payload" => Some(Self::Payload),
            _ => None,
        }
    }
}

struct CachedIoCwasm {
    key: u64,
    byte_len: usize,
    frames: Vec<SlabArc<Frame>>,
    text_start_page: usize,
    text_end_page: usize,
}

pub struct CachedPayload {
    pub key: u64,
    pub byte_len: usize,
    frames: Vec<SlabArc<Frame>>,
}

impl CachedPayload {
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> usize {
        if offset >= self.byte_len || dst.is_empty() {
            return 0;
        }
        let max_len = (self.byte_len - offset).min(dst.len());
        let mut copied = 0usize;
        while copied < max_len {
            let cur = offset + copied;
            let page_idx = cur >> PAGE_SIZE_SMALL_LOG2;
            let page_off = cur & ((PAGE_SIZE_SMALL as usize) - 1);
            let chunk = ((PAGE_SIZE_SMALL as usize) - page_off).min(max_len - copied);
            let phys = self.frames[page_idx].get().unwrap().start();
            let src = (phys + PAGING_DIRECT_MAP_OFFSET + (page_off as u64)) as *const u8;
            unsafe {
                core::ptr::copy_nonoverlapping(src, dst.as_mut_ptr().add(copied), chunk);
            }
            copied += chunk;
        }
        copied
    }
}

struct InFlightWaiter {
    kind: CacheKind,
    key: u64,
    wait_obj: Arc<SysObject>,
    signaled: Arc<AtomicBool>,
}

impl InFlightWaiter {
    fn signal(&self) {
        if !self.signaled.swap(true, Ordering::AcqRel) {
            self.wait_obj.mark_done();
            self.wait_obj.wake(false);
        }
    }
}

/// Owned by the `SysObject` returned to the single-flight loader. If the loader
/// exits or closes the handle without calling `put`, `Drop` clears the in-flight
/// slot and wakes all waiting processes so nothing can deadlock.
struct CacheLoaderToken {
    kind: CacheKind,
    key: u64,
    wait_obj: Arc<SysObject>,
    signaled: Arc<AtomicBool>,
}

impl Drop for CacheLoaderToken {
    fn drop(&mut self) {
        let mut state = CACHE_STATE.lock(line!());
        state.in_flight.retain(|e| {
            !(e.kind == self.kind && e.key == self.key && Arc::ptr_eq(&e.wait_obj, &self.wait_obj))
        });
        drop(state);
        if !self.signaled.swap(true, Ordering::AcqRel) {
            self.wait_obj.mark_done();
            self.wait_obj.wake(false);
        }
    }
}

struct CacheState {
    io_cwasm: Vec<Arc<CachedIoCwasm>>,
    payloads: Vec<Arc<CachedPayload>>,
    payload_bytes: usize,
    in_flight: Vec<InFlightWaiter>,
}

impl CacheState {
    const fn new() -> Self {
        Self {
            io_cwasm: Vec::new(),
            payloads: Vec::new(),
            payload_bytes: 0,
            in_flight: Vec::new(),
        }
    }

    fn take_in_flight(&mut self, kind: CacheKind, key: u64) -> Option<InFlightWaiter> {
        let pos = self
            .in_flight
            .iter()
            .position(|e| e.kind == kind && e.key == key)?;
        Some(self.in_flight.swap_remove(pos))
    }
}

static CACHE_STATE: SpinLock<CacheState> = SpinLock::new(CacheState::new());

pub fn lookup_payload(key: u64, expected_len: usize) -> Option<Arc<CachedPayload>> {
    let state = CACHE_STATE.lock(line!());
    state
        .payloads
        .iter()
        .find(|p| p.key == key && p.byte_len == expected_len)
        .cloned()
}

fn copy_user_pages_to_frames(
    user_pages: &[crate::mm::user::PinnedUserPage],
    byte_len: usize,
) -> Result<(Vec<SlabArc<Frame>>, Vec<u64>), AllocationFailure> {
    let aligned = align_up(byte_len as u64, PAGE_SIZE_SMALL);
    let num_pages = (aligned >> PAGE_SIZE_SMALL_LOG2) as usize;
    if user_pages.len() < num_pages {
        return Err(moto_rt::E_INVALID_ARGUMENT.into());
    }
    let mut frames = Vec::new();
    let mut phys_addrs = Vec::new();
    frames
        .try_reserve_exact(num_pages)
        .map_err(|_| AllocationFailure::Code(moto_rt::E_OUT_OF_MEMORY))?;
    phys_addrs
        .try_reserve_exact(num_pages)
        .map_err(|_| AllocationFailure::Code(moto_rt::E_OUT_OF_MEMORY))?;

    let mut remaining = byte_len;
    for upage in user_pages.iter().take(num_pages) {
        let frame = allocate_frame(PageType::SmallPage, AllocationClass::Kernel)?;
        let phys = frame.get().unwrap().start();
        let dst = (phys + PAGING_DIRECT_MAP_OFFSET) as *mut u8;
        let copy_len = remaining.min(PAGE_SIZE_SMALL as usize);
        if copy_len > 0 {
            let src = upage.kernel_addr() as *const u8;
            unsafe {
                core::ptr::copy_nonoverlapping(src, dst, copy_len);
            }
        }
        if copy_len < (PAGE_SIZE_SMALL as usize) {
            unsafe {
                core::ptr::write_bytes(
                    dst.add(copy_len),
                    0,
                    (PAGE_SIZE_SMALL as usize) - copy_len,
                );
            }
        }
        remaining = remaining.saturating_sub(copy_len);
        phys_addrs.push(phys);
        frames.push(frame);
    }
    Ok((frames, phys_addrs))
}

/// Handles `SysObj::create_res1(SysHandle::KERNEL, 0, "vmm_cache:...")`.
///
/// Protocol:
/// - `op=acquire;kind=<io_cwasm|core_cwasm|payload>;key=<u64>`:
///   - HIT: returns `(mapped_vaddr_or_NONE, byte_len)` with `byte_len > 0 && byte_len != u64::MAX`
///   - WAIT: returns `(wait_handle, 0)` (caller waits via `SysCpu::wait`, puts handle, retries)
///   - LOAD: returns `(loader_token_handle, u64::MAX)` (caller reads file, calls `put`, puts handle)
/// - `op=put;kind=<...>;key=<u64>;addr=<u64>;size=<u64>`:
///   - Validates/caches immutable copy, wakes all waiters; for `io_cwasm` also maps shared
///     `RO`/`R+X` frames into caller and returns `(mapped_vaddr, byte_len)`.
pub(crate) fn handle_syscall(
    thread: &Thread,
    parent: SysHandle,
    args: &str,
) -> Result<(SysHandle, u64), AllocationFailure> {
    if parent != SysHandle::KERNEL {
        return Err(moto_rt::E_INVALID_ARGUMENT.into());
    }
    if (thread.capabilities() & CAP_VMM) == 0 {
        return Err(moto_rt::E_NOT_ALLOWED.into());
    }

    let mut op: Option<&str> = None;
    let mut kind: Option<CacheKind> = None;
    let mut key: Option<u64> = None;
    let mut addr: Option<u64> = None;
    let mut size: Option<u64> = None;

    for part in args.split(';') {
        if part.is_empty() {
            continue;
        }
        let Some((k, v)) = part.split_once('=') else {
            return Err(moto_rt::E_INVALID_ARGUMENT.into());
        };
        match k {
            "op" => op = Some(v),
            "kind" => kind = CacheKind::parse(v),
            "key" => key = Some(parse_u64_arg(v)?),
            "addr" => addr = Some(parse_u64_arg(v)?),
            "size" => size = Some(parse_u64_arg(v)?),
            _ => return Err(moto_rt::E_INVALID_ARGUMENT.into()),
        }
    }

    let (Some(op), Some(kind), Some(key)) = (op, kind, key) else {
        return Err(moto_rt::E_INVALID_ARGUMENT.into());
    };

    match op {
        "acquire" => handle_acquire(thread, kind, key),
        "put" => {
            let (Some(addr), Some(size)) = (addr, size) else {
                return Err(moto_rt::E_INVALID_ARGUMENT.into());
            };
            handle_put(thread, kind, key, addr, size)
        }
        _ => Err(moto_rt::E_INVALID_ARGUMENT.into()),
    }
}

fn handle_acquire(
    thread: &Thread,
    kind: CacheKind,
    key: u64,
) -> Result<(SysHandle, u64), AllocationFailure> {
    let owner = thread.owner();
    let space = owner.address_space();

    let mut state = CACHE_STATE.lock(line!());
    match kind {
        CacheKind::IoCwasm => {
            if let Some(entry) = state.io_cwasm.iter().find(|e| e.key == key).cloned() {
                drop(state);
                let seg = space.map_ro_exec_frames(
                    &entry.frames,
                    entry.text_start_page,
                    entry.text_end_page,
                )?;
                return Ok((SysHandle::from(seg.start), entry.byte_len as u64));
            }
        }
        CacheKind::CoreCwasm => {
            if let Some(entry) =
                MotorWasmRuntime::<MotorHvCore, MotorCoreBridge>::lookup_cached_by_key(key)
            {
                drop(state);
                return Ok((SysHandle::NONE, entry.byte_len as u64));
            }
        }
        CacheKind::Payload => {
            if let Some(entry) = state.payloads.iter().find(|e| e.key == key).cloned() {
                drop(state);
                return Ok((SysHandle::NONE, entry.byte_len as u64));
            }
        }
    }

    if let Some(inflight) = state
        .in_flight
        .iter()
        .find(|e| e.kind == kind && e.key == key)
    {
        let wait_obj = inflight.wait_obj.clone();
        drop(state);
        return Ok((owner.add_object(wait_obj), 0));
    }

    let wait_obj = SysObject::new(Arc::new(format!("vmm_cache_wait:{key:#x}")));
    let signaled = Arc::new(AtomicBool::new(false));
    state.in_flight.push(InFlightWaiter {
        kind,
        key,
        wait_obj: wait_obj.clone(),
        signaled: signaled.clone(),
    });
    drop(state);

    let token = Arc::new(CacheLoaderToken {
        kind,
        key,
        wait_obj,
        signaled,
    });
    let token_obj = SysObject::new_owned(
        Arc::new(format!("vmm_cache_loader:{key:#x}")),
        token,
        Arc::downgrade(&owner),
    );
    Ok((owner.add_object(token_obj), u64::MAX))
}

fn handle_put(
    thread: &Thread,
    kind: CacheKind,
    key: u64,
    addr: u64,
    size: u64,
) -> Result<(SysHandle, u64), AllocationFailure> {
    let max_size = match kind {
        CacheKind::IoCwasm | CacheKind::CoreCwasm => MAX_SINGLE_CWASM_BYTES,
        CacheKind::Payload => MAX_SINGLE_PAYLOAD_BYTES,
    };
    let byte_len = usize::try_from(size).map_err(|_| moto_rt::E_INVALID_ARGUMENT)?;
    if byte_len == 0 || byte_len > max_size || (addr & (PAGE_SIZE_SMALL - 1)) != 0 {
        return Err(moto_rt::E_INVALID_ARGUMENT.into());
    }

    let owner = thread.owner();
    let space = owner.address_space();
    let user_pages = pin_user_range(space, addr, size, false)?;

    match kind {
        CacheKind::IoCwasm => {
            let (frames, phys_addrs) = copy_user_pages_to_frames(&user_pages, byte_len)?;
            drop(user_pages);

            let tmp_seg = vmem_map_phys_pages_rw(&phys_addrs)?;
            let slice = unsafe {
                core::slice::from_raw_parts(tmp_seg.start as usize as *const u8, byte_len)
            };
            let val_res = super::verify_no_fp::validate_cwasm_and_text_range(slice);
            vmem_unmap_phys_pages(tmp_seg, &phys_addrs);

            let (text_off, text_size) = val_res.map_err(|err| {
                log::error!("vmm_cache: io_cwasm validation failed: {err}");
                AllocationFailure::Code(moto_rt::E_INVALID_ARGUMENT)
            })?;
            let page_mask = (PAGE_SIZE_SMALL as usize) - 1;
            if (text_off & page_mask) != 0 || (text_size & page_mask) != 0 {
                log::error!(
                    "vmm_cache: unaligned io_cwasm .text ({text_off:#x}, {text_size:#x})"
                );
                return Err(moto_rt::E_INVALID_ARGUMENT.into());
            }
            let text_start_page = text_off >> PAGE_SIZE_SMALL_LOG2;
            let text_end_page = (text_off + text_size) >> PAGE_SIZE_SMALL_LOG2;
            if text_end_page > frames.len() {
                return Err(moto_rt::E_INVALID_ARGUMENT.into());
            }

            let entry = Arc::new(CachedIoCwasm {
                key,
                byte_len,
                frames,
                text_start_page,
                text_end_page,
            });
            let inflight = {
                let mut state = CACHE_STATE.lock(line!());
                state.io_cwasm.retain(|e| e.key != key);
                if state.io_cwasm.len() >= MAX_IO_CWASM_ENTRIES {
                    state.io_cwasm.remove(0);
                }
                state.io_cwasm.push(entry.clone());
                state.take_in_flight(kind, key)
            };
            if let Some(w) = inflight {
                w.signal();
            }

            let seg = space.map_ro_exec_frames(
                &entry.frames,
                entry.text_start_page,
                entry.text_end_page,
            )?;
            Ok((SysHandle::from(seg.start), byte_len as u64))
        }
        CacheKind::CoreCwasm => {
            let res = MotorWasmRuntime::<MotorHvCore, MotorCoreBridge>::load_or_cache_module(
                &user_pages,
                byte_len,
                Some(key),
            );
            drop(user_pages);
            res.map_err(|err| {
                log::error!("vmm_cache: core_cwasm load failed: {err}");
                AllocationFailure::Code(moto_rt::E_INVALID_ARGUMENT)
            })?;
            let inflight = CACHE_STATE.lock(line!()).take_in_flight(kind, key);
            if let Some(w) = inflight {
                w.signal();
            }
            Ok((SysHandle::NONE, byte_len as u64))
        }
        CacheKind::Payload => {
            let (frames, _) = copy_user_pages_to_frames(&user_pages, byte_len)?;
            drop(user_pages);
            let entry = Arc::new(CachedPayload {
                key,
                byte_len,
                frames,
            });
            let inflight = {
                let mut state = CACHE_STATE.lock(line!());
                if let Some(pos) = state.payloads.iter().position(|e| e.key == key) {
                    let old = state.payloads.remove(pos);
                    state.payload_bytes = state.payload_bytes.saturating_sub(old.byte_len);
                }
                while !state.payloads.is_empty()
                    && (state.payloads.len() >= MAX_PAYLOAD_ENTRIES
                        || state.payload_bytes + byte_len > MAX_PAYLOAD_TOTAL_BYTES)
                {
                    let old = state.payloads.remove(0);
                    state.payload_bytes = state.payload_bytes.saturating_sub(old.byte_len);
                }
                state.payload_bytes += byte_len;
                state.payloads.push(entry);
                state.take_in_flight(kind, key)
            };
            if let Some(w) = inflight {
                w.signal();
            }
            Ok((SysHandle::NONE, byte_len as u64))
        }
    }
}
