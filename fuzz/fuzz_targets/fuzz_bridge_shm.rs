#![no_main]

use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::sync::atomic::Ordering;

use libfuzzer_sys::fuzz_target;
use vmm_core::host::abi::{
    BridgeShm, CORE_MSG_SERIAL_TX, CORE_MSG_SHUTDOWN, CORE_MSG_VIRTIO_NOTIFY, CoreToIoEntry,
    IO_MSG_SERIAL_RX, IO_MSG_VIRTIO_IRQ, IoToCoreEntry, try_spin_lock,
};

fn take_u32(cur: &mut &[u8]) -> u32 {
    if cur.len() >= 4 {
        let v = u32::from_le_bytes(cur[..4].try_into().unwrap());
        *cur = &cur[4..];
        v
    } else {
        0
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 16 {
        return;
    }

    let layout = Layout::new::<BridgeShm>();
    let shm = unsafe { alloc_zeroed(layout) as *mut BridgeShm };
    if shm.is_null() {
        return;
    }

    let copy_len = data.len().min(core::mem::size_of::<BridgeShm>());
    unsafe {
        core::ptr::copy_nonoverlapping(data.as_ptr(), shm as *mut u8, copy_len);

        let mut op_cur = if data.len() > 32 {
            &data[data.len() - 16..]
        } else {
            data
        };
        let sel = take_u32(&mut op_cur);
        let aux = take_u32(&mut op_cur);
        let dev = take_u32(&mut op_cur);
        let msg_kind = take_u32(&mut op_cur);

        // Keep lock bits mostly unlocked so fuzzing reaches coalescing/bounds paths deeply,
        // while still exercising poisoned locks via selector bits.
        if (sel & 0x0f) != 0 {
            (*shm).c2i_lock.store(0, Ordering::Relaxed);
            (*shm).i2c_lock.store(0, Ordering::Relaxed);
        }

        let mut c2i = CoreToIoEntry {
            msg_type: match sel % 3 {
                0 => CORE_MSG_VIRTIO_NOTIFY,
                1 => CORE_MSG_SERIAL_TX,
                _ => CORE_MSG_SHUTDOWN,
            },
            aux_u16: aux as u16,
            dev: dev as u64,
            ..Default::default()
        };
        let fill = (aux as usize).min(c2i.data.len()).min(data.len());
        c2i.data[..fill].copy_from_slice(&data[..fill]);

        let i2c = IoToCoreEntry {
            msg_type: if (msg_kind & 1) == 0 {
                IO_MSG_VIRTIO_IRQ
            } else {
                IO_MSG_SERIAL_RX
            },
            irq_kind: (msg_kind >> 8) as u16,
            queue_index: (msg_kind >> 16) as u16,
            dev: dev as u64,
            ..Default::default()
        };

        let _ = try_spin_lock(&(*shm).c2i_lock, 8);
        (*shm)
            .c2i_lock
            .store(if (sel & 0x10) == 0 { 0 } else { 1 }, Ordering::Relaxed);
        let _ = BridgeShm::push_core_to_io(shm, c2i);
        let _ = BridgeShm::pop_core_to_io(shm);
        let _ = BridgeShm::push_io_to_core(shm, i2c);
        let _ = BridgeShm::pop_io_to_core(shm);

        dealloc(shm as *mut u8, layout);
    }
});
