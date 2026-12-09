// SPDX-License-Identifier: GPL-2.0
// `#![no_std]` Linux Ring-0 Wasmtime runtime adapter (`W^X` `CustomCodeMemory` over `vmap` +
// `PAGE_KERNEL_ROX`, page-aligned `MemoryCreator`, CET IBT guard, and worker `Store`s).
#![allow(clippy::missing_safety_doc)]

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::mem::{align_of, size_of};
use core::ptr::{null_mut, NonNull};

use sha2::{Digest, Sha256};
use vmm_core::host::abi::{VcpuCommPage, VmmInitDesc, VMM_CORE_ABI_VERSION};
use vmm_core::host::{HvError, VmmCoreBridge, VmmHostCore};
use wasmtime::{
    Config, CustomCodeMemory, Engine, ExternType, Instance, LinearMemory, Linker, MemoryCreator,
    MemoryRequest, MemoryType, Module, SharedMemory, Store, TypedFunc, Val,
};

use crate::host_impl::{
    register_bridge_imports, register_core_imports, CoreBridgeWasmCtx, CoreHvWasmCtx,
};
use crate::kapi::{
    airlock_kapi_exec_alloc_from_file, airlock_kapi_exec_alloc_from_kernel,
    airlock_kapi_exec_alloc_from_user, airlock_kapi_exec_free, airlock_kapi_exec_set_rx,
    airlock_kapi_linmem_alloc, airlock_kapi_linmem_free, airlock_kapi_linmem_grow, copy_from_user,
    inc_cwasm_cache, try_box, try_vec_with_capacity, AirlockExecBuf, AirlockFileId,
    AirlockLinmem, CwasmCacheGuard, KernelFile, KernelMutex, LockClass, WasmCallGuard,
    PAGE_SIZE_4K,
};

// ============================================================================
// Page-Aligned Immovable `MemoryCreator` for Ring-0 `SharedMemory`
// ============================================================================

struct LinuxLinearMemory {
    raw: *mut AirlockLinmem,
    base_ptr: NonNull<u8>,
    byte_len: usize,
    byte_cap: usize,
}

unsafe impl Send for LinuxLinearMemory {}
unsafe impl Sync for LinuxLinearMemory {}

impl Drop for LinuxLinearMemory {
    fn drop(&mut self) {
        unsafe {
            airlock_kapi_linmem_free(self.raw);
        }
    }
}

unsafe impl LinearMemory for LinuxLinearMemory {
    fn byte_size(&self) -> usize {
        self.byte_len
    }

    fn byte_capacity(&self) -> usize {
        self.byte_cap
    }

    fn grow_to(&mut self, new_size: usize) -> wasmtime::Result<()> {
        wasmtime::ensure!(
            new_size <= self.byte_cap,
            "LinuxLinearMemory growth beyond reserved capacity ({new_size:#x} > {:#x})",
            self.byte_cap,
        );
        let page = PAGE_SIZE_4K as usize;
        let aligned_new = new_size
            .checked_add(page - 1)
            .ok_or_else(|| wasmtime::format_err!("linear memory growth alignment overflow"))?
            & !(page - 1);
        let rc = unsafe { airlock_kapi_linmem_grow(self.raw, aligned_new) };
        wasmtime::ensure!(
            rc == 0,
            "airlock_kapi_linmem_grow({aligned_new:#x}) failed: {rc}",
        );
        self.byte_len = new_size;
        Ok(())
    }

    fn as_ptr(&self) -> *mut u8 {
        self.base_ptr.as_ptr()
    }
}

struct LinuxMemoryCreator {
    growth_headroom: usize,
}

unsafe impl MemoryCreator for LinuxMemoryCreator {
    fn new_memory(&self, request: &MemoryRequest<'_>) -> wasmtime::Result<Box<dyn LinearMemory>> {
        wasmtime::ensure!(
            request.guard_size_in_bytes() == 0 && request.reserved_size_in_bytes() == 0,
            "LinuxMemoryCreator requires zero guard/reservation sizes",
        );
        let minimum = request.minimum();
        let wanted = minimum
            .checked_add(self.growth_headroom)
            .ok_or_else(|| wasmtime::format_err!("linear memory allocation overflow"))?;
        let capped = request.maximum().map_or(wanted, |max| wanted.min(max));
        let page = PAGE_SIZE_4K as usize;
        let raw_cap = capped.max(minimum).max(page);
        let aligned_cap = raw_cap
            .checked_add(page - 1)
            .ok_or_else(|| wasmtime::format_err!("linear memory page alignment overflow"))?
            & !(page - 1);
        let aligned_min = minimum
            .max(page)
            .checked_add(page - 1)
            .ok_or_else(|| wasmtime::format_err!("linear memory min alignment overflow"))?
            & !(page - 1);
        let mut raw: *mut AirlockLinmem = null_mut();
        let mut base_va: *mut u8 = null_mut();
        let rc = unsafe {
            airlock_kapi_linmem_alloc(aligned_min, aligned_cap, &mut raw, &mut base_va)
        };
        wasmtime::ensure!(
            rc == 0,
            "airlock_kapi_linmem_alloc(min={aligned_min:#x}, cap={aligned_cap:#x}) failed: {rc}",
        );
        let base_ptr = NonNull::new(base_va).ok_or_else(|| {
            unsafe { airlock_kapi_linmem_free(raw) };
            wasmtime::OutOfMemory::new(aligned_min)
        })?;
        let boxed = try_box(LinuxLinearMemory {
            raw,
            base_ptr,
            byte_len: minimum,
            byte_cap: aligned_cap,
        })
        .map_err(|_| wasmtime::OutOfMemory::new(size_of::<LinuxLinearMemory>()))?;
        Ok(boxed)
    }
}

// ============================================================================
// Strict `W^X` `CustomCodeMemory` Backed by `vmap(PAGE_KERNEL_RO)` + `PAGE_KERNEL_ROX`
// ============================================================================

struct LinuxCodeMemory {
    raw_buf: *mut AirlockExecBuf,
    base_va: usize,
}

unsafe impl Send for LinuxCodeMemory {}
unsafe impl Sync for LinuxCodeMemory {}

impl CustomCodeMemory for LinuxCodeMemory {
    fn required_alignment(&self) -> usize {
        PAGE_SIZE_4K as usize
    }

    fn publish_executable(&self, ptr: *const u8, len: usize) -> wasmtime::Result<()> {
        if len == 0 {
            return Ok(());
        }
        let off = (ptr as usize)
            .checked_sub(self.base_va)
            .ok_or_else(|| wasmtime::format_err!("publish_executable ptr below base"))?;
        let rc = unsafe { airlock_kapi_exec_set_rx(self.raw_buf, off, len, true) };
        wasmtime::ensure!(rc == 0, "airlock_kapi_exec_set_rx(true) failed: {rc}");
        Ok(())
    }

    fn unpublish_executable(&self, ptr: *const u8, len: usize) -> wasmtime::Result<()> {
        if len == 0 {
            return Ok(());
        }
        let off = (ptr as usize)
            .checked_sub(self.base_va)
            .ok_or_else(|| wasmtime::format_err!("unpublish_executable ptr below base"))?;
        let rc = unsafe { airlock_kapi_exec_set_rx(self.raw_buf, off, len, false) };
        wasmtime::ensure!(rc == 0, "airlock_kapi_exec_set_rx(false) failed: {rc}");
        Ok(())
    }
}

/// Owns the `vmap`'d private 4 KiB pages containing the validated `.cwasm` image.
/// Must be dropped strictly after `Module` so `CodeMemory::drop` unpublishes `.text` first.
pub struct CwasmCodeBacking {
    raw: *mut AirlockExecBuf,
    ro_ptr: *mut u8,
    byte_len: usize,
}

unsafe impl Send for CwasmCodeBacking {}
unsafe impl Sync for CwasmCodeBacking {}

impl CwasmCodeBacking {
    fn from_alloc_result(
        rc: i32,
        raw: *mut AirlockExecBuf,
        ro_ptr: *mut u8,
        byte_len: usize,
        op_name: &str,
    ) -> Result<Self, String> {
        if rc < 0 || raw.is_null() || ro_ptr.is_null() {
            return Err(format!("{op_name} failed: {rc}"));
        }
        Ok(Self {
            raw,
            ro_ptr,
            byte_len,
        })
    }

    #[allow(dead_code)]
    pub fn from_user(uaddr: u64, byte_len: usize) -> Result<Self, String> {
        if byte_len == 0 {
            return Err("empty .cwasm image".into());
        }
        let mut raw = null_mut();
        let mut ro_ptr = null_mut();
        let rc = unsafe {
            airlock_kapi_exec_alloc_from_user(
                uaddr as usize as *const u8,
                byte_len,
                &mut raw,
                &mut ro_ptr,
            )
        };
        Self::from_alloc_result(
            rc,
            raw,
            ro_ptr,
            byte_len,
            "airlock_kapi_exec_alloc_from_user",
        )
    }

    pub fn from_kernel_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.is_empty() {
            return Err("empty .cwasm image".into());
        }
        let mut raw = null_mut();
        let mut ro_ptr = null_mut();
        let rc = unsafe {
            airlock_kapi_exec_alloc_from_kernel(
                bytes.as_ptr(),
                bytes.len(),
                &mut raw,
                &mut ro_ptr,
            )
        };
        Self::from_alloc_result(
            rc,
            raw,
            ro_ptr,
            bytes.len(),
            "airlock_kapi_exec_alloc_from_kernel",
        )
    }

    pub fn from_file(file: &KernelFile, byte_len: usize) -> Result<Self, String> {
        if byte_len == 0 {
            return Err("empty .cwasm image".into());
        }
        let mut raw = null_mut();
        let mut ro_ptr = null_mut();
        let rc = unsafe {
            airlock_kapi_exec_alloc_from_file(file.as_raw(), byte_len, &mut raw, &mut ro_ptr)
        };
        Self::from_alloc_result(
            rc,
            raw,
            ro_ptr,
            byte_len,
            "airlock_kapi_exec_alloc_from_file",
        )
    }

    pub fn as_slice(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.ro_ptr as *const u8, self.byte_len) }
    }

    pub fn non_null_slice(&self) -> NonNull<[u8]> {
        let ptr = core::ptr::slice_from_raw_parts_mut(self.ro_ptr, self.byte_len);
        NonNull::new(ptr).unwrap()
    }
}

impl Drop for CwasmCodeBacking {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { airlock_kapi_exec_free(self.raw) };
            self.raw = null_mut();
        }
    }
}

const MAX_CACHED_CWASM: usize = 8;
const MAX_CWASM_BYTES: usize = 16 << 20;
const VERIFY_CHUNK_BYTES: usize = 32 * 1024;

struct TlsClearGuard;

impl Drop for TlsClearGuard {
    fn drop(&mut self) {
        crate::kapi::wasmtime_tls_clear_current();
    }
}

/// Cached, validated, `.text`-published `.cwasm` image + Wasmtime `Engine` / `Module`.
/// Field drop order is load-bearing: `module` drops first (calling `unpublish_executable`
/// while `engine`'s `LinuxCodeMemory` is valid), then `engine`, then `_code_backing` (`vunmap`).
pub struct CachedCwasm {
    file_id: Option<AirlockFileId>,
    sha256: [u8; 32],
    byte_len: usize,
    pub ibt_safe: bool,
    pub memory_ty: MemoryType,
    pub module: Module,
    pub engine: Engine,
    _code_backing: CwasmCodeBacking,
}

struct CwasmCacheSlot(UnsafeCell<Vec<Arc<CachedCwasm>>>);

// Safety: `CWASM_CACHE` is accessed strictly while holding `CwasmCacheGuard` (`airlock_cwasm_cache_mutex`).
unsafe impl Sync for CwasmCacheSlot {}

static CWASM_CACHE: CwasmCacheSlot = CwasmCacheSlot(UnsafeCell::new(Vec::new()));

fn alloc_chunk_buf(max_needed: usize) -> Result<Vec<u8>, String> {
    let cap = max_needed.clamp(1, VERIFY_CHUNK_BYTES);
    let mut buf = Vec::new();
    buf.try_reserve_exact(cap)
        .map_err(|_| format!("failed reserving {cap} bytes for .cwasm chunk buffer"))?;
    buf.resize(cap, 0);
    Ok(buf)
}

fn verify_file_matches_slice(file: &KernelFile, expected: &[u8]) -> Result<bool, String> {
    let mut chunk = alloc_chunk_buf(expected.len())?;
    let mut offset = 0usize;
    while offset < expected.len() {
        let want = (expected.len() - offset).min(chunk.len());
        let n = file
            .read_at(offset as u64, &mut chunk[..want])
            .map_err(|rc| format!("file read(.cwasm verify) failed: {rc}"))?;
        if n == 0 || chunk[..n] != expected[offset..offset + n] {
            return Ok(false);
        }
        offset += n;
    }

    let mut extra = [0u8; 1];
    let tail = file
        .read_at(expected.len() as u64, &mut extra)
        .map_err(|rc| format!("file read(.cwasm tail) failed: {rc}"))?;
    Ok(tail == 0)
}

fn hash_file_streaming(file: &KernelFile, byte_len: usize) -> Result<[u8; 32], String> {
    let mut chunk = alloc_chunk_buf(byte_len)?;
    let mut hasher = Sha256::new();
    let mut offset = 0usize;
    while offset < byte_len {
        let want = (byte_len - offset).min(chunk.len());
        let n = file
            .read_at(offset as u64, &mut chunk[..want])
            .map_err(|rc| format!("file read(.cwasm hash) failed: {rc}"))?;
        if n == 0 {
            return Err(format!("unexpected EOF hashing .cwasm at offset {offset}"));
        }
        hasher.update(&chunk[..n]);
        offset += n;
    }
    Ok(hasher.finalize().into())
}

impl CachedCwasm {
    fn cache_promote(cache: &mut Vec<Arc<Self>>, pos: usize) -> Arc<Self> {
        if pos + 1 < cache.len() {
            let entry = cache.remove(pos);
            let cloned = Arc::clone(&entry);
            cache.push(entry);
            cloned
        } else {
            Arc::clone(&cache[pos])
        }
    }

    fn cache_insert(cache: &mut Vec<Arc<Self>>, entry: Arc<Self>) -> Option<Arc<Self>> {
        let evicted = if cache.len() >= MAX_CACHED_CWASM {
            Some(cache.remove(0))
        } else {
            None
        };
        cache.push(entry);
        evicted
    }

    #[inline(never)]
    fn build_wasm_engine(code_backing: &CwasmCodeBacking) -> Result<Engine, String> {
        let mut config = Config::new();
        config.wasm_threads(true);
        config.shared_memory(true);
        config.wasm_simd(false);
        config.wasm_relaxed_simd(false);
        config.signals_based_traps(false);
        config.memory_init_cow(false);
        config.memory_guard_size(0);
        config.memory_reservation(0);
        config.memory_reservation_for_growth(8 << 20);
        config.asan_compatible_code(true);
        config.with_host_memory(Arc::new(LinuxMemoryCreator {
            growth_headroom: 8 << 20,
        }));
        config.with_custom_code_memory(Some(Arc::new(LinuxCodeMemory {
            raw_buf: code_backing.raw,
            base_va: code_backing.ro_ptr as usize,
        })));
        unsafe {
            config.x86_float_abi_ok(true);
            config.detect_host_feature(detect_x86_host_feature);
        }

        Engine::new(&config).map_err(|e| format!("Engine::new failed: {e}"))
    }

    #[inline(never)]
    fn deserialize_cwasm_module(
        engine: &Engine,
        code_backing: &CwasmCodeBacking,
    ) -> Result<Module, String> {
        unsafe { Module::deserialize_raw(engine, code_backing.non_null_slice()) }
            .map_err(|e| format!("Module::deserialize_raw failed: {e}"))
    }

    #[inline(never)]
    fn extract_shared_memory_ty(module: &Module) -> Result<MemoryType, String> {
        for imp in module.imports() {
            if imp.module() == "env" && imp.name() == "memory" {
                if let ExternType::Memory(ty) = imp.ty() {
                    return Ok(ty);
                }
            }
        }
        MemoryType::shared(17, 16384).map_err(|e| format!("MemoryType::shared failed: {e}"))
    }

    #[inline(never)]
    fn build_entry(
        sha256: [u8; 32],
        byte_len: usize,
        file_id: Option<AirlockFileId>,
        code_backing: CwasmCodeBacking,
    ) -> Result<Arc<Self>, String> {
        let ibt_safe = crate::verify_no_fp::validate_cwasm_ibt(code_backing.as_slice())?;

        let engine = Self::build_wasm_engine(&code_backing)?;
        let module = Self::deserialize_cwasm_module(&engine, &code_backing)?;
        let memory_ty = Self::extract_shared_memory_ty(&module)?;

        Ok(Arc::new(Self {
            file_id,
            sha256,
            byte_len,
            ibt_safe,
            memory_ty,
            module,
            engine,
            _code_backing: code_backing,
        }))
    }

    #[inline(never)]
    fn load_file_miss_locked(
        cache: &mut Vec<Arc<Self>>,
        file: &KernelFile,
        byte_len: usize,
        orig_fid: &AirlockFileId,
    ) -> Result<(Arc<Self>, Option<Arc<Self>>), String> {
        let code_backing = CwasmCodeBacking::from_file(file, byte_len)?;
        let actual_digest: [u8; 32] = Sha256::digest(code_backing.as_slice()).into();
        let entry_fid = file
            .stat()
            .ok()
            .filter(|post_fid| *post_fid == *orig_fid && post_fid.open_for_write == 0)
            .map(|_| *orig_fid);
        let entry = Self::build_entry(actual_digest, byte_len, entry_fid, code_backing)?;
        let evicted = Self::cache_insert(cache, Arc::clone(&entry));
        Ok((entry, evicted))
    }

    pub fn get_or_load_from_file(file: &KernelFile, byte_len: usize) -> Result<Arc<Self>, String> {
        if byte_len == 0 || byte_len > MAX_CWASM_BYTES {
            return Err(format!("invalid .cwasm size {byte_len:#x}"));
        }

        let _tls_guard = TlsClearGuard;
        let fid = file
            .stat()
            .map_err(|rc| format!("file stat(.cwasm) failed: {rc}"))?;

        // Fast path: O(1) inode metadata match under lock + lockless 32 KiB memcmp outside lock.
        if fid.open_for_write == 0 && fid.size == byte_len as u64 {
            let candidate = {
                let _guard = CwasmCacheGuard::lock();
                let cache = unsafe { &mut *CWASM_CACHE.0.get() };
                cache
                    .iter()
                    .position(|e| e.file_id == Some(fid) && e.byte_len == byte_len)
                    .map(|pos| Self::cache_promote(cache, pos))
            };
            if let Some(hit) = candidate {
                if verify_file_matches_slice(file, hit._code_backing.as_slice())? {
                    inc_cwasm_cache(true);
                    return Ok(hit);
                }
            }
        }

        // Fallback / cold miss: stream SHA-256 outside lock using a 32 KiB chunk buffer.
        let digest = hash_file_streaming(file, byte_len)?;
        {
            let _guard = CwasmCacheGuard::lock();
            let cache = unsafe { &mut *CWASM_CACHE.0.get() };
            if let Some(pos) = cache
                .iter()
                .position(|e| e.sha256 == digest && e.byte_len == byte_len)
            {
                let hit = Self::cache_promote(cache, pos);
                drop(_guard);
                if verify_file_matches_slice(file, hit._code_backing.as_slice())? {
                    inc_cwasm_cache(true);
                    return Ok(hit);
                }
            } else {
                let (entry, evicted) =
                    Self::load_file_miss_locked(cache, file, byte_len, &fid)?;
                drop(_guard);
                drop(evicted);
                inc_cwasm_cache(false);
                return Ok(entry);
            }
        }

        // Rare race: file changed between hash and verify; re-hash and load single-flight.
        let fresh_digest = hash_file_streaming(file, byte_len)?;
        let _guard = CwasmCacheGuard::lock();
        let cache = unsafe { &mut *CWASM_CACHE.0.get() };
        if let Some(pos) = cache
            .iter()
            .position(|e| e.sha256 == fresh_digest && e.byte_len == byte_len)
        {
            let hit = Self::cache_promote(cache, pos);
            drop(_guard);
            if verify_file_matches_slice(file, hit._code_backing.as_slice())? {
                inc_cwasm_cache(true);
                return Ok(hit);
            }
            return Err("concurrent .cwasm modification during cache verification".into());
        }
        let (entry, evicted) = Self::load_file_miss_locked(cache, file, byte_len, &fid)?;
        drop(_guard);
        drop(evicted);
        inc_cwasm_cache(false);
        Ok(entry)
    }

    pub fn get_or_load_from_user(uaddr: u64, byte_len: usize) -> Result<Arc<Self>, String> {
        if byte_len == 0 || byte_len > MAX_CWASM_BYTES {
            return Err(format!("invalid .cwasm size {byte_len:#x}"));
        }

        let mut staging = Vec::new();
        staging
            .try_reserve_exact(byte_len)
            .map_err(|_| format!("failed reserving {byte_len} bytes for .cwasm staging"))?;
        staging.resize(byte_len, 0);
        copy_from_user(&mut staging, uaddr)
            .map_err(|rc| format!("copy_from_user(.cwasm) failed: {rc}"))?;

        let digest: [u8; 32] = Sha256::digest(&staging).into();

        let _tls_guard = TlsClearGuard;
        let _guard = CwasmCacheGuard::lock();
        let cache = unsafe { &mut *CWASM_CACHE.0.get() };

        if let Some(pos) = cache.iter().position(|e| {
            e.sha256 == digest
                && e.byte_len == byte_len
                && e._code_backing.as_slice() == staging.as_slice()
        }) {
            let hit = Self::cache_promote(cache, pos);
            drop(_guard);
            drop(staging);
            inc_cwasm_cache(true);
            return Ok(hit);
        }

        let code_backing = CwasmCodeBacking::from_kernel_bytes(&staging)?;
        drop(staging);

        let entry = Self::build_entry(digest, byte_len, None, code_backing)?;
        let evicted = Self::cache_insert(cache, Arc::clone(&entry));
        drop(_guard);
        drop(evicted);
        inc_cwasm_cache(false);
        Ok(entry)
    }
}

pub fn clear_cwasm_cache() {
    let _tls_guard = TlsClearGuard;
    let drained = {
        let _guard = CwasmCacheGuard::lock();
        let cache = unsafe { &mut *CWASM_CACHE.0.get() };
        core::mem::take(cache)
    };
    drop(drained);
}

pub struct LinuxWasmState<H: VmmHostCore + ?Sized, B: VmmCoreBridge + ?Sized> {
    pub hv: CoreHvWasmCtx<H>,
    pub bridge: CoreBridgeWasmCtx<B>,
}

pub struct VcpuWasmWorker<H: VmmHostCore + ?Sized, B: VmmCoreBridge + ?Sized> {
    pub store: Store<LinuxWasmState<H, B>>,
    pub _instance: Instance,
    pub on_vcpu_exit: TypedFunc<u32, i32>,
    pub comm_offset: usize,
}

pub struct RxWasmWorker<H: VmmHostCore + ?Sized, B: VmmCoreBridge + ?Sized> {
    pub store: Store<LinuxWasmState<H, B>>,
    pub _instance: Instance,
    pub on_bridge_rx: TypedFunc<(), i32>,
}

/// Per-VM Wasmtime linear memory and bridge-RX worker, holding an `Arc` to [`CachedCwasm`].
/// Field drop order is load-bearing: `rx_worker` (`Store` + `Instance`) drops BEFORE `cached`.
pub struct LinuxWasmRuntime<H: VmmHostCore + ?Sized, B: VmmCoreBridge + ?Sized> {
    pub rx_worker: KernelMutex<RxWasmWorker<H, B>>,
    pub shared_memory: SharedMemory,
    pub num_cpus: u32,
    pub ibt_safe: bool,
    pub cached: Arc<CachedCwasm>,
}

fn bind_worker_stack<T>(
    store: &mut Store<T>,
    instance: &Instance,
    stack_top: u32,
) -> Result<(), String> {
    if stack_top == 0 || (stack_top & 15) != 0 {
        return Err(format!("invalid Wasm worker stack_top {stack_top:#x}"));
    }
    let sp = instance
        .get_global(&mut *store, "__stack_pointer")
        .ok_or_else(|| "missing __stack_pointer global in vmm-core".to_string())?;
    sp.set(&mut *store, Val::I32(stack_top as i32))
        .map_err(|e| format!("failed setting __stack_pointer: {e}"))
}

fn detect_x86_host_feature(feature: &str) -> Option<bool> {
    let l1 = core::arch::x86_64::__cpuid(1);
    let l7 = if core::arch::x86_64::__cpuid(0).eax >= 7 {
        core::arch::x86_64::__cpuid_count(7, 0)
    } else {
        core::arch::x86_64::CpuidResult {
            eax: 0,
            ebx: 0,
            ecx: 0,
            edx: 0,
        }
    };
    let ext1 = if core::arch::x86_64::__cpuid(0x8000_0000).eax >= 0x8000_0001 {
        core::arch::x86_64::__cpuid(0x8000_0001)
    } else {
        core::arch::x86_64::CpuidResult {
            eax: 0,
            ebx: 0,
            ecx: 0,
            edx: 0,
        }
    };
    match feature {
        "sse3" => Some((l1.ecx & (1 << 0)) != 0),
        "ssse3" => Some((l1.ecx & (1 << 9)) != 0),
        "fma" => Some((l1.ecx & (1 << 12)) != 0),
        "cmpxchg16b" => Some((l1.ecx & (1 << 13)) != 0),
        "sse4.1" => Some((l1.ecx & (1 << 19)) != 0),
        "sse4.2" => Some((l1.ecx & (1 << 20)) != 0),
        "popcnt" => Some((l1.ecx & (1 << 23)) != 0),
        "avx" => Some((l1.ecx & (1 << 28)) != 0),
        "bmi1" => Some((l7.ebx & (1 << 3)) != 0),
        "avx2" => Some((l7.ebx & (1 << 5)) != 0),
        "bmi2" => Some((l7.ebx & (1 << 8)) != 0),
        "avx512f" => Some((l7.ebx & (1 << 16)) != 0),
        "avx512dq" => Some((l7.ebx & (1 << 17)) != 0),
        "avx512vl" => Some((l7.ebx & (1 << 31)) != 0),
        "avx512vbmi" => Some((l7.ecx & (1 << 1)) != 0),
        "avx512vnni" => Some((l7.ecx & (1 << 11)) != 0),
        "avx512bitalg" => Some((l7.ecx & (1 << 12)) != 0),
        "lzcnt" => Some((ext1.ecx & (1 << 5)) != 0),
        _ => Some(false),
    }
}

pub type InstantiatedWasmVm<H, B> = (Arc<LinuxWasmRuntime<H, B>>, Vec<VcpuWasmWorker<H, B>>);

impl<H: VmmHostCore + ?Sized, B: VmmCoreBridge + ?Sized> LinuxWasmRuntime<H, B> {
    pub fn instantiate(
        cached: Arc<CachedCwasm>,
        host: Arc<H>,
        bridge: Arc<B>,
    ) -> Result<InstantiatedWasmVm<H, B>, String> {
        let ibt_safe = cached.ibt_safe;
        let _tls_guard = TlsClearGuard;
        let engine = &cached.engine;
        let module = &cached.module;

        let shared_memory = SharedMemory::new(engine, cached.memory_ty.clone())
            .map_err(|e| format!("SharedMemory::new failed: {e}"))?;

        let mut init_store = Store::new(
            engine,
            LinuxWasmState {
                hv: CoreHvWasmCtx::new(host.clone(), shared_memory.clone()),
                bridge: CoreBridgeWasmCtx::new(bridge.clone(), shared_memory.clone()),
            },
        );

        let mut linker = Linker::<LinuxWasmState<H, B>>::new(engine);
        linker
            .define(&init_store, "env", "memory", shared_memory.clone())
            .map_err(|e| format!("linker.define memory failed: {e}"))?;
        register_core_imports(&mut linker, |st| &mut st.hv)
            .map_err(|e| format!("register_core_imports failed: {e}"))?;
        register_bridge_imports(&mut linker, |st| &mut st.bridge)
            .map_err(|e| format!("register_bridge_imports failed: {e}"))?;

        let init_instance = {
            let _ibt = WasmCallGuard::enter(ibt_safe);
            linker
                .instantiate(&mut init_store, module)
                .map_err(|e| format!("init instantiate failed: {e}"))?
        };
        let vmm_init = init_instance
            .get_typed_func::<(u32, u32), i32>(&mut init_store, "vmm_init")
            .map_err(|e| format!("missing vmm_init: {e}"))?;
        let _vmm_reset = init_instance
            .get_typed_func::<(), i32>(&mut init_store, "vmm_reset")
            .map_err(|e| format!("missing vmm_reset: {e}"))?;

        let sp_global = init_instance
            .get_global(&mut init_store, "__stack_pointer")
            .ok_or_else(|| "missing __stack_pointer global in vmm-core".to_string())?;
        let initial_sp = match sp_global.get(&mut init_store) {
            Val::I32(v) if v >= 64 => v as u32,
            other => return Err(format!("unexpected __stack_pointer value: {other:?}")),
        };
        let desc_ptr = (initial_sp - 64) & !15;
        if (desc_ptr as usize)
            .checked_add(size_of::<VmmInitDesc>())
            .is_none_or(|end| end > shared_memory.data().len())
        {
            return Err(format!("desc_ptr {desc_ptr:#x} out of linear memory bounds"));
        }
        sp_global
            .set(&mut init_store, Val::I32(desc_ptr as i32))
            .map_err(|e| format!("failed reserving VmmInitDesc stack slot: {e}"))?;

        let init_rc = {
            let _ibt = WasmCallGuard::enter(ibt_safe);
            vmm_init
                .call(&mut init_store, (VMM_CORE_ABI_VERSION, desc_ptr))
                .map_err(|e| format!("vmm_init trapped: {e}"))?
        };
        if init_rc < 0 {
            return Err(format!(
                "vmm_init returned {:?}",
                HvError::from_code(init_rc)
            ));
        }

        let desc: VmmInitDesc = unsafe {
            core::ptr::read_unaligned(
                shared_memory.data().as_ptr().add(desc_ptr as usize) as *const VmmInitDesc,
            )
        };
        let num_cpus = desc.num_cpus;
        if num_cpus == 0 || num_cpus > 64 {
            return Err(format!("invalid VmmInitDesc.num_cpus={num_cpus}"));
        }
        if desc.comm_page_stride as usize != size_of::<VcpuCommPage>() {
            return Err(format!(
                "VmmInitDesc.comm_page_stride mismatch ({} != {})",
                desc.comm_page_stride,
                size_of::<VcpuCommPage>(),
            ));
        }

        let comm_base = desc.comm_pages_ptr as usize;
        let comm_total = (num_cpus as usize)
            .checked_mul(size_of::<VcpuCommPage>())
            .ok_or_else(|| "VcpuCommPage size overflow".to_string())?;
        if comm_base
            .checked_add(comm_total)
            .is_none_or(|end| end > shared_memory.data().len())
        {
            return Err(format!(
                "comm_base {comm_base:#x} out of linear memory bounds"
            ));
        }
        let host_comm_addr = unsafe { shared_memory.data().as_ptr().add(comm_base) as usize };
        if !host_comm_addr.is_multiple_of(align_of::<VcpuCommPage>()) {
            return Err(format!(
                "unaligned VcpuCommPage host addr {host_comm_addr:#x}"
            ));
        }

        let stacks_base = desc.stacks_base_ptr as usize;
        let stack_size = desc.stack_stride as usize;
        if stack_size < 4096 || (stack_size & 15) != 0 || (stacks_base & 15) != 0 {
            return Err(format!(
                "invalid worker stack layout base={stacks_base:#x} size={stack_size:#x}"
            ));
        }
        let stacks_total = ((num_cpus as usize) + 1)
            .checked_mul(stack_size)
            .ok_or_else(|| "worker stack total size overflow".to_string())?;
        if stacks_base
            .checked_add(stacks_total)
            .is_none_or(|end| end > shared_memory.data().len())
        {
            return Err(format!(
                "worker_stacks_base {stacks_base:#x} out of linear memory bounds"
            ));
        }

        let mut vcpu_workers = try_vec_with_capacity(num_cpus as usize)
            .map_err(|_| "failed allocating vcpu_workers vec".to_string())?;
        for vcpu_id in 0..num_cpus {
            let stack_top = (stacks_base + ((vcpu_id as usize) + 1) * stack_size) as u32;
            let mut store = Store::new(
                engine,
                LinuxWasmState {
                    hv: CoreHvWasmCtx::new(host.clone(), shared_memory.clone()),
                    bridge: CoreBridgeWasmCtx::new(bridge.clone(), shared_memory.clone()),
                },
            );
            let instance = {
                let _ibt = WasmCallGuard::enter(ibt_safe);
                linker
                    .instantiate(&mut store, module)
                    .map_err(|e| format!("vcpu {vcpu_id} instantiate failed: {e}"))?
            };
            bind_worker_stack(&mut store, &instance, stack_top)?;
            let on_vcpu_exit = instance
                .get_typed_func::<u32, i32>(&mut store, "vmm_on_vcpu_exit")
                .map_err(|e| format!("missing vmm_on_vcpu_exit: {e}"))?;

            vcpu_workers.push(VcpuWasmWorker {
                store,
                _instance: instance,
                on_vcpu_exit,
                comm_offset: comm_base + (vcpu_id as usize) * size_of::<VcpuCommPage>(),
            });
        }

        let rx_stack_top = (stacks_base + ((num_cpus as usize) + 1) * stack_size) as u32;
        let mut rx_store = Store::new(
            engine,
            LinuxWasmState {
                hv: CoreHvWasmCtx::new(host, shared_memory.clone()),
                bridge: CoreBridgeWasmCtx::new(bridge, shared_memory.clone()),
            },
        );
        let rx_instance = {
            let _ibt = WasmCallGuard::enter(ibt_safe);
            linker
                .instantiate(&mut rx_store, module)
                .map_err(|e| format!("rx instantiate failed: {e}"))?
        };
        bind_worker_stack(&mut rx_store, &rx_instance, rx_stack_top)?;
        let on_bridge_rx = rx_instance
            .get_typed_func::<(), i32>(&mut rx_store, "vmm_on_bridge_rx")
            .map_err(|e| format!("missing vmm_on_bridge_rx: {e}"))?;

        drop(init_store);

        let rx_worker = KernelMutex::new(
            LockClass::RxWorker,
            RxWasmWorker {
                store: rx_store,
                _instance: rx_instance,
                on_bridge_rx,
            },
        )
        .map_err(|_| "failed allocating rx_worker mutex".to_string())?;

        let rt = Arc::new(Self {
            rx_worker,
            shared_memory,
            num_cpus,
            ibt_safe,
            cached,
        });

        Ok((rt, vcpu_workers))
    }
}
