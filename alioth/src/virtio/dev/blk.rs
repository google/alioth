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

#[cfg(target_os = "linux")]
use std::collections::HashMap;
use std::io::{self, ErrorKind, IoSlice, IoSliceMut, Read};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::Arc;
use std::thread::JoinHandle;

#[cfg(target_os = "linux")]
use io_uring::cqueue::Entry as Cqe;
#[cfg(target_os = "linux")]
use io_uring::opcode;
#[cfg(target_os = "linux")]
use io_uring::types::{Fd, FsyncFlags};
use mio::Registry;
use mio::event::Event;
use serde::Deserialize;
use serde_aco::Help;
use snafu::ResultExt;
use zerocopy::{FromBytes, FromZeros, Immutable, IntoBytes};

use crate::blk::qcow2::{QCOW2_MAX_BACKING_DEPTH, Qcow2, Qcow2Options};
use crate::blk::{self, ImageFormat, LockedFile, SECTOR_SIZE};
use crate::sync::notifier::Notifier;
use crate::virtio::dev::{DevSpec, Virtio, WorkerParam};
use crate::virtio::queue::{DescChain, Status as QStatus, VirtQueue};
use crate::virtio::worker::WorkerApi;
#[cfg(target_os = "linux")]
use crate::virtio::worker::io_uring::{ActiveIoUring, BufferAction, IoUring, VirtioIoUring};
use crate::virtio::worker::mio::{ActiveMio, Mio, VirtioMio};
use crate::virtio::{DeviceId, FEATURE_BUILT_IN, IrqSender, Result, error};
use crate::{bitflags, consts, impl_mmio_for_zerocopy};

consts! {
    pub struct RequestType(u32) {
        IN = 0;
        OUT = 1;
        FLUSH = 4;
        GET_ID = 8;
        GET_LIFETIME = 10;
        DISCARD = 11;
        WRITE_ZEROES = 13;
        SECURE_ERASE = 14;
    }
}

consts! {
    pub struct Status(u8) {
        OK = 0;
        IOERR = 1;
        UNSUPP = 2;
    }
}

#[repr(C)]
#[derive(Debug, FromBytes, Immutable, IntoBytes)]
pub struct Request {
    type_: RequestType,
    reserved: u32,
    sector: u64,
}

pub const VIRTIO_BLK_ID_SIZE: usize = 20;

bitflags! {
    pub struct BlockFeature(u128) {
        SIZE_MAX = 1 << 1;
        SEG_MAX = 1 << 2;
        GEOMETRY = 1 << 4;
        RO = 1 << 5;
        BLK_SIZE = 1 << 6;
        FLUSH = 1 << 9;
        TOPOLOGY = 1 << 10;
        CONFIG_WCE = 1 << 11;
        MQ = 1 << 12;
        DISCARD = 1 << 13;
        WRITE_ZEROS = 1 << 14;
        LIFETIME = 1 << 15;
        SECURE_ERASE = 1 << 16;
    }
}

#[derive(Debug, Default, FromZeros, Immutable, IntoBytes)]
#[repr(C)]
pub struct BlockConfig {
    capacity: u64,
    size_max: u32,
    seg_max: u32,

    // geometry
    cylinders: u16,
    heads: u8,
    sectors: u8,

    blk_size: u32,

    // topology
    physical_block_exp: u8,
    alignment_offset: u8,
    min_io_size: u16,
    opt_io_size: u32,

    writeback: u8,
    unused0: u8,
    num_queues: u16,
    max_discard_sectors: u32,
    max_discard_seg: u32,
    discard_sector_alignment: u32,
    max_write_zeroes_sectors: u32,
    max_write_zeroes_seg: u32,
    write_zeroes_may_unmap: u8,
    _unused1: [u8; 3],
    max_secure_erase_sectors: u32,
    max_secure_erase_seg: u32,
    secure_erase_sector_alignment: u32,
}
impl_mmio_for_zerocopy!(BlockConfig);

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Help)]
pub struct BlkFileSpec {
    /// Path to a disk image.
    pub path: Box<Path>,
    /// Disk image format. [default: raw]
    #[serde(default)]
    pub format: ImageFormat,
    /// Set the device as readonly. [default: false]
    #[serde(default)]
    pub readonly: bool,
    /// Allow opening QCOW2 backing files. [default: false]
    #[serde(default)]
    pub backing_files: bool,
    /// System API for asynchronous IO.
    #[serde(default)]
    pub api: WorkerApi,
}

impl DevSpec for BlkFileSpec {
    type Device = Block;

    fn build(self, name: impl Into<Arc<str>>) -> Result<Block> {
        Block::new(self, name)
    }
}

#[derive(Debug)]
enum BlkBackend {
    Raw(LockedFile),
    Qcow2(Box<Qcow2>),
}

impl BlkBackend {
    fn open(spec: &BlkFileSpec) -> Result<(Self, u64)> {
        let path = spec.path.as_ref();
        match spec.format {
            ImageFormat::Raw => {
                let file = blk::open_locked(path, spec.readonly)?;
                let len = file.metadata().context(error::AccessFile { path })?.len();
                Ok((BlkBackend::Raw(file), len))
            }
            ImageFormat::Qcow2 => {
                let img = Qcow2::open(
                    path,
                    Qcow2Options {
                        readonly: spec.readonly,
                        max_backing_depth: spec.backing_files.then_some(QCOW2_MAX_BACKING_DEPTH),
                    },
                )?;
                let len = img.size();
                Ok((BlkBackend::Qcow2(Box::new(img)), len))
            }
        }
    }

    fn read_at(&mut self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        match self {
            BlkBackend::Raw(file) => blk::read_exact_zero_tail(file, buf, offset, 0),
            BlkBackend::Qcow2(img) => img.read_at(buf, offset),
        }
    }

    fn write_at(&mut self, buf: &[u8], offset: u64) -> io::Result<()> {
        match self {
            BlkBackend::Raw(file) => file.write_all_at(buf, offset),
            BlkBackend::Qcow2(img) => img.write_at(buf, offset),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            BlkBackend::Raw(file) => file.sync_data(),
            BlkBackend::Qcow2(img) => img.flush(),
        }
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy)]
enum Qcow2InFlight {
    Read { host_offset: u64 },
    Write { host_offset: u64 },
    Flush,
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct UringState {
    qcow2_in_flight: HashMap<u16, Qcow2InFlight>,
}

#[cfg(target_os = "linux")]
impl UringState {
    fn new() -> Self {
        Self {
            qcow2_in_flight: HashMap::new(),
        }
    }
}

enum BlkRequest<'d, 'm> {
    Done {
        written: u32,
    },
    In {
        data: &'d mut IoSliceMut<'m>,
        offset: u64,
        status: &'d mut u8,
    },
    Out {
        data: &'d IoSlice<'m>,
        offset: u64,
        status: &'d mut u8,
    },
    Flush {
        status: &'d mut u8,
    },
}

#[derive(Debug)]
pub struct Block {
    name: Arc<str>,
    config: Arc<BlockConfig>,
    disk: BlkBackend,
    feature: BlockFeature,
    api: WorkerApi,
    #[cfg(target_os = "linux")]
    uring: UringState,
}

impl Block {
    pub fn new(spec: BlkFileSpec, name: impl Into<Arc<str>>) -> Result<Self> {
        let (disk, len) = BlkBackend::open(&spec)?;
        let Some(aligned_len) = len.checked_next_multiple_of(SECTOR_SIZE as u64) else {
            return Err(ErrorKind::FileTooLarge.into()).context(error::AccessFile {
                path: spec.path.as_ref(),
            });
        };
        let capacity = aligned_len / SECTOR_SIZE as u64;
        let config = BlockConfig {
            // The device capacity is the virtual disk size rounded up to whole
            // 512-byte sectors, so an unaligned tail (e.g. a 461-byte file)
            // still appears as a full, NUL-padded sector instead of silently
            // truncating the last bytes. `read_exact_zero_tail` / `Qcow2::read_at`
            // serve the bytes beyond the virtual size as zeroes.
            capacity,
            num_queues: 1,
            ..Default::default()
        };
        let config = Arc::new(config);
        let mut feature = BlockFeature::FLUSH;
        if spec.readonly {
            feature |= BlockFeature::RO;
        }
        Ok(Block {
            name: name.into(),
            disk,
            config,
            feature,
            api: spec.api,
            #[cfg(target_os = "linux")]
            uring: UringState::new(),
        })
    }

    /// Returns the offset of the data of `request` in the disk image, or
    /// logs and returns `None` if `len` bytes from its sector are not whole
    /// sectors within the capacity of the device.
    fn check_range(&self, request: &Request, len: usize) -> Option<u64> {
        let capacity = self.config.capacity;
        let sector = request.sector;
        let nb_sectors = (len / SECTOR_SIZE) as u64;
        if len.is_multiple_of(SECTOR_SIZE) && sector <= capacity && nb_sectors <= capacity - sector
        {
            Some(sector * SECTOR_SIZE as u64)
        } else {
            log::error!(
                "{}: {:?} out of range: sector={sector:#x}, len={len:#x}, capacity={capacity:#x}",
                self.name,
                request.type_,
            );
            None
        }
    }

    fn handle_desc<'d, 'm>(&self, desc: &'d mut DescChain<'m>) -> Result<BlkRequest<'d, 'm>> {
        let [hdr, data_out @ ..] = &desc.readable[..] else {
            return error::InvalidBuffer.fail();
        };
        let Ok(request) = Request::read_from_bytes(hdr) else {
            return error::InvalidBuffer.fail();
        };
        let [data_in @ .., status_buf] = &mut desc.writable[..] else {
            return error::InvalidBuffer.fail();
        };
        let [status] = &mut status_buf[..] else {
            return error::InvalidBuffer.fail();
        };
        match request.type_ {
            RequestType::IN => {
                let [data] = data_in else {
                    return error::InvalidBuffer.fail();
                };
                let Some(offset) = self.check_range(&request, data.len()) else {
                    *status = Status::IOERR.into();
                    return Ok(BlkRequest::Done { written: 1 });
                };
                Ok(BlkRequest::In {
                    data,
                    offset,
                    status,
                })
            }
            RequestType::OUT => {
                if self.feature.contains(BlockFeature::RO) {
                    log::error!("{}: attempt to write to a read-only device", self.name);
                    *status = Status::IOERR.into();
                    return Ok(BlkRequest::Done { written: 1 });
                }
                let [data] = data_out else {
                    return error::InvalidBuffer.fail();
                };
                let Some(offset) = self.check_range(&request, data.len()) else {
                    *status = Status::IOERR.into();
                    return Ok(BlkRequest::Done { written: 1 });
                };
                Ok(BlkRequest::Out {
                    data,
                    offset,
                    status,
                })
            }
            RequestType::FLUSH => Ok(BlkRequest::Flush { status }),
            RequestType::GET_ID => {
                let mut name_bytes = self.name.as_bytes();
                let count = name_bytes.read_vectored(data_in)? as u32;
                *status = Status::OK.into();
                Ok(BlkRequest::Done { written: 1 + count })
            }
            unknown => {
                log::error!("{}: unimplemented op: {unknown:#x?}", self.name);
                *status = Status::UNSUPP.into();
                Ok(BlkRequest::Done { written: 1 })
            }
        }
    }
}

impl Virtio for Block {
    type Config = BlockConfig;
    type Feature = BlockFeature;

    fn id(&self) -> DeviceId {
        DeviceId::BLOCK
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn num_queues(&self) -> u16 {
        self.config.num_queues
    }

    fn config(&self) -> Arc<BlockConfig> {
        self.config.clone()
    }

    fn feature(&self) -> u128 {
        self.feature.bits() | FEATURE_BUILT_IN
    }

    fn spawn_worker<S>(self, param: WorkerParam<S>) -> Result<(JoinHandle<()>, Arc<Notifier>)>
    where
        S: IrqSender,
    {
        match self.api {
            #[cfg(target_os = "linux")]
            WorkerApi::IoUring => IoUring::spawn_worker(self, param),
            WorkerApi::Mio => Mio::spawn_worker(self, param),
        }
    }
}

impl VirtioMio for Block {
    fn reset(&mut self, _registry: &Registry) {}

    fn activate<Q, S>(
        &mut self,
        _feature: u128,
        _active_mio: &mut ActiveMio<'_, Q, S>,
    ) -> Result<()>
    where
        Q: VirtQueue,
        S: IrqSender,
    {
        Ok(())
    }

    fn handle_event<'a, Q, S>(
        &mut self,
        _event: &Event,
        _active_mio: &mut ActiveMio<'_, Q, S>,
    ) -> Result<()>
    where
        Q: VirtQueue,
        S: IrqSender,
    {
        Ok(())
    }

    fn handle_queue<Q, S>(&mut self, index: u16, active_mio: &mut ActiveMio<'_, Q, S>) -> Result<()>
    where
        Q: VirtQueue,
        S: IrqSender,
    {
        let Some(Some(queue)) = active_mio.queues.get_mut(index as usize) else {
            log::error!("{}: invalid queue index {index}", self.name);
            return Ok(());
        };
        queue.handle_desc(index, active_mio.irq_sender, |chain| {
            let written_len = match Block::handle_desc(self, chain) {
                Err(e) => {
                    log::error!("{}: handle descriptor: {e}", self.name);
                    0
                }
                Ok(BlkRequest::Done { written }) => written,
                Ok(BlkRequest::In {
                    data,
                    offset,
                    status,
                }) => match self.disk.read_at(data, offset) {
                    Ok(_) => {
                        *status = Status::OK.into();
                        data.len() as u32 + 1
                    }
                    Err(e) => {
                        log::error!("{}: read: {e}", self.name);
                        *status = Status::IOERR.into();
                        1
                    }
                },
                Ok(BlkRequest::Out {
                    data,
                    offset,
                    status,
                }) => {
                    match self.disk.write_at(data, offset) {
                        Ok(_) => *status = Status::OK.into(),
                        Err(e) => {
                            log::error!("{}: write: {e}", self.name);
                            *status = Status::IOERR.into();
                        }
                    }
                    1
                }
                Ok(BlkRequest::Flush { status }) => {
                    match self.disk.flush() {
                        Ok(_) => *status = Status::OK.into(),
                        Err(e) => {
                            log::error!("{}: flush: {e}", self.name);
                            *status = Status::IOERR.into();
                        }
                    }
                    1
                }
            };
            Ok(QStatus::Done { len: written_len })
        })
    }
}

#[cfg(target_os = "linux")]
impl VirtioIoUring for Block {
    fn activate<Q, S>(&mut self, _feature: u128, _ring: &mut ActiveIoUring<'_, Q, S>) -> Result<()>
    where
        S: IrqSender,
        Q: VirtQueue,
    {
        Ok(())
    }

    fn reset(&mut self) {
        self.uring.qcow2_in_flight.clear();
    }

    fn handle_desc(&mut self, _q_index: u16, chain: &mut DescChain) -> Result<BufferAction> {
        let chain_id = chain.id();
        let req = Block::handle_desc(self, chain)?;
        match (&mut self.disk, req) {
            (_, BlkRequest::Done { written }) => Ok(BufferAction::Written(written)),
            (BlkBackend::Raw(file), BlkRequest::In { data, offset, .. }) => {
                let fd = Fd(file.as_raw_fd());
                let read = opcode::Read::new(fd, data.as_mut_ptr(), data.len() as u32)
                    .offset(offset)
                    .build();
                Ok(BufferAction::Sqe(read))
            }
            (BlkBackend::Raw(file), BlkRequest::Out { data, offset, .. }) => {
                let fd = Fd(file.as_raw_fd());
                let write = opcode::Write::new(fd, data.as_ptr(), data.len() as u32)
                    .offset(offset)
                    .build();
                Ok(BufferAction::Sqe(write))
            }
            (BlkBackend::Raw(file), BlkRequest::Flush { .. }) => {
                let fd = Fd(file.as_raw_fd());
                let flush = opcode::Fsync::new(fd).flags(FsyncFlags::DATASYNC).build();
                Ok(BufferAction::Sqe(flush))
            }
            (
                BlkBackend::Qcow2(img),
                BlkRequest::In {
                    data,
                    offset,
                    status,
                },
            ) => match img.map_single_cluster(offset, data.len(), false) {
                Ok(Some(host_offset)) => {
                    let fd = Fd(img.file().as_raw_fd());
                    let read = opcode::Read::new(fd, data.as_mut_ptr(), data.len() as u32)
                        .offset(host_offset)
                        .build();
                    self.uring
                        .qcow2_in_flight
                        .insert(chain_id, Qcow2InFlight::Read { host_offset });
                    Ok(BufferAction::Sqe(read))
                }
                Ok(None) => {
                    // Drain any in-flight SQEs before running a synchronous
                    // multi-cluster/backing/compressed read so ordering is preserved.
                    if !self.uring.qcow2_in_flight.is_empty() {
                        return Ok(BufferAction::Break);
                    }
                    match img.read_at(data, offset) {
                        Ok(()) => {
                            *status = Status::OK.into();
                            Ok(BufferAction::Written(data.len() as u32 + 1))
                        }
                        Err(e) => {
                            log::error!("{}: read: {e}", self.name);
                            *status = Status::IOERR.into();
                            Ok(BufferAction::Written(1))
                        }
                    }
                }
                Err(e) => {
                    log::error!("{}: read map: {e}", self.name);
                    *status = Status::IOERR.into();
                    Ok(BufferAction::Written(1))
                }
            },
            (
                BlkBackend::Qcow2(img),
                BlkRequest::Out {
                    data,
                    offset,
                    status,
                },
            ) => match img.map_single_cluster(offset, data.len(), true) {
                Ok(Some(host_offset)) => {
                    let fd = Fd(img.file().as_raw_fd());
                    let write = opcode::Write::new(fd, data.as_ptr(), data.len() as u32)
                        .offset(host_offset)
                        .build();
                    self.uring
                        .qcow2_in_flight
                        .insert(chain_id, Qcow2InFlight::Write { host_offset });
                    Ok(BufferAction::Sqe(write))
                }
                Ok(None) => {
                    // Drain in-flight SQEs before mutating L1/L2/refcount metadata.
                    if !self.uring.qcow2_in_flight.is_empty() {
                        return Ok(BufferAction::Break);
                    }
                    match img.write_at(data, offset) {
                        Ok(()) => *status = Status::OK.into(),
                        Err(e) => {
                            log::error!("{}: write: {e}", self.name);
                            *status = Status::IOERR.into();
                        }
                    }
                    Ok(BufferAction::Written(1))
                }
                Err(e) => {
                    log::error!("{}: write map: {e}", self.name);
                    *status = Status::IOERR.into();
                    Ok(BufferAction::Written(1))
                }
            },
            (BlkBackend::Qcow2(img), BlkRequest::Flush { .. }) => {
                // Ensure all previously submitted writes finish before flushing.
                if !self.uring.qcow2_in_flight.is_empty() {
                    return Ok(BufferAction::Break);
                }
                let fd = Fd(img.file().as_raw_fd());
                let flush = opcode::Fsync::new(fd).flags(FsyncFlags::DATASYNC).build();
                self.uring
                    .qcow2_in_flight
                    .insert(chain_id, Qcow2InFlight::Flush);
                Ok(BufferAction::Sqe(flush))
            }
        }
    }

    fn complete_desc(&mut self, q_index: u16, chain: &mut DescChain, cqe: &Cqe) -> Result<u32> {
        let result = cqe.result();
        let status_code = if result >= 0 {
            Status::OK
        } else {
            let err = io::Error::from_raw_os_error(-result);
            log::error!("{}: queue-{q_index} io error: {err}", self.name);
            Status::IOERR
        };

        match &self.disk {
            BlkBackend::Qcow2(img) => {
                let Some(op) = self.uring.qcow2_in_flight.remove(&chain.id()) else {
                    return error::InvalidBuffer.fail();
                };
                let [data_in @ .., status_buf] = &mut chain.writable[..] else {
                    return error::InvalidBuffer.fail();
                };
                let [status] = &mut status_buf[..] else {
                    return error::InvalidBuffer.fail();
                };
                match op {
                    Qcow2InFlight::Read { host_offset } => {
                        let [data] = data_in else {
                            return error::InvalidBuffer.fail();
                        };
                        let Ok(filled) = usize::try_from(result) else {
                            *status = Status::IOERR.into();
                            return Ok(1);
                        };
                        if filled < data.len()
                            && let Err(e) = blk::read_at_zero_eof(
                                img.file(),
                                &mut data[filled..],
                                host_offset + filled as u64,
                            )
                        {
                            log::error!("{}: queue-{q_index} read: {e}", self.name);
                            *status = Status::IOERR.into();
                            return Ok(1);
                        }
                        *status = Status::OK.into();
                        Ok(data.len() as u32 + 1)
                    }
                    Qcow2InFlight::Write { host_offset } => {
                        let Ok(written) = usize::try_from(result) else {
                            *status = Status::IOERR.into();
                            return Ok(1);
                        };
                        let [_, data_out @ ..] = &chain.readable[..] else {
                            return error::InvalidBuffer.fail();
                        };
                        let [data] = data_out else {
                            return error::InvalidBuffer.fail();
                        };
                        if written < data.len()
                            && let Err(e) = img
                                .file()
                                .write_all_at(&data[written..], host_offset + written as u64)
                        {
                            log::error!("{}: queue-{q_index} write: {e}", self.name);
                            *status = Status::IOERR.into();
                            return Ok(1);
                        }
                        *status = Status::OK.into();
                        Ok(1)
                    }
                    Qcow2InFlight::Flush => {
                        *status = status_code.into();
                        Ok(1)
                    }
                }
            }
            BlkBackend::Raw(file) => match Block::handle_desc(self, chain)? {
                // The header is read from guest memory again, so a driver that
                // changed it while the request was in flight can end up here.
                // The status is already set.
                BlkRequest::Done { written } => Ok(written),
                BlkRequest::Flush { status } => {
                    *status = status_code.into();
                    Ok(1)
                }
                BlkRequest::In {
                    data,
                    offset,
                    status,
                } => {
                    let Ok(filled) = usize::try_from(result) else {
                        *status = Status::IOERR.into();
                        return Ok(1);
                    };
                    if filled < data.len()
                        && let Err(e) = blk::read_exact_zero_tail(file, data, offset, filled)
                    {
                        log::error!("{}: queue-{q_index} read: {e}", self.name);
                        *status = Status::IOERR.into();
                        return Ok(1);
                    }
                    *status = Status::OK.into();
                    Ok(data.len() as u32 + 1)
                }
                BlkRequest::Out { status, .. } => {
                    *status = status_code.into();
                    Ok(1)
                }
            },
        }
    }
}

#[cfg(test)]
#[path = "blk_test.rs"]
mod tests;
