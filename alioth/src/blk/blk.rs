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

#[path = "qcow2/qcow2.rs"]
pub mod qcow2;

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, ErrorKind};
use std::ops::Deref;
use std::os::unix::fs::FileExt;
use std::path::Path;

use serde::Deserialize;
use serde_aco::Help;
use snafu::{ResultExt, Snafu};

use crate::blk::qcow2::{
    QCOW2_MAX_CLUSTER_BITS, QCOW2_MAX_REFCOUNT_ORDER, QCOW2_MIN_CLUSTER_BITS, Qcow2Compression,
    Qcow2IncompatibleFeatures,
};
use crate::errors::{DebugTrace, trace_error};

pub const SECTOR_SIZE: usize = 1 << 9;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Help)]
pub enum ImageFormat {
    /// Raw disk image.
    #[default]
    #[serde(alias = "raw")]
    Raw,
    /// QEMU Copy-On-Write v2/v3 disk image.
    #[serde(alias = "qcow2")]
    Qcow2,
}

#[trace_error]
#[derive(Snafu, DebugTrace)]
#[snafu(module, visibility(pub), context(suffix(false)))]
pub enum Error {
    #[snafu(display("Cannot access file {path:?}"))]
    AccessFile { path: Box<Path>, error: io::Error },
    #[snafu(display("Failed to lock file {path:?}"))]
    LockFile {
        path: Box<Path>,
        error: TryLockError,
    },
    #[snafu(display("Error from OS"), context(false))]
    System { error: io::Error },
    #[snafu(display("Invalid qcow2 magic number: expected {magic:x?}, found {found:x?}"))]
    InvalidMagic { magic: [u8; 4], found: [u8; 4] },
    #[snafu(display("Unsupported qcow2 version {version}"))]
    UnsupportedVersion { version: u32 },
    #[snafu(display(
        "Cluster bits {bits} not in [{QCOW2_MIN_CLUSTER_BITS}, {QCOW2_MAX_CLUSTER_BITS}]"
    ))]
    InvalidClusterBits { bits: u32 },
    #[snafu(display("Invalid qcow2 header length {length}"))]
    InvalidHeaderLength { length: u32 },
    #[snafu(display("Unsupported qcow2 encryption method {method}"))]
    UnsupportedEncryption { method: u32 },
    #[snafu(display("Unsupported qcow2 incompatible features: {features:?}"))]
    UnsupportedFeatures { features: Qcow2IncompatibleFeatures },
    #[snafu(display("Unsupported qcow2 compression type: {compression:?}"))]
    UnsupportedCompression { compression: Qcow2Compression },
    #[snafu(display("Invalid qcow2 refcount order {order}, max is {QCOW2_MAX_REFCOUNT_ORDER}"))]
    InvalidRefcountOrder { order: u32 },
    #[snafu(display("Writable qcow2 images with internal snapshots are not supported"))]
    SnapshotsNotSupported,
    #[snafu(display("QCOW2 backing files are disabled"))]
    BackingFilesDisabled,
    #[snafu(display("Unsupported qcow2 backing file format {format:?}"))]
    UnsupportedBackingFormat { format: String },
    #[snafu(display("Backing file chain exceeds maximum depth"))]
    BackingDepthExceeded,
    #[snafu(display("Corrupt qcow2 image: {reason}"))]
    CorruptImage { reason: &'static str },
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// An open [`File`] holding an advisory flock that is explicitly released on
/// drop (avoiding transient lock retention across concurrent `fork`/`exec`).
#[derive(Debug)]
pub(crate) struct LockedFile(File);

impl Deref for LockedFile {
    type Target = File;

    fn deref(&self) -> &File {
        &self.0
    }
}

impl Drop for LockedFile {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

pub(crate) fn open_locked(path: &Path, readonly: bool) -> Result<LockedFile> {
    let file = OpenOptions::new()
        .read(true)
        .write(!readonly)
        .open(path)
        .context(error::AccessFile { path })?;
    let ctx_lock = error::LockFile { path };
    if readonly {
        file.try_lock_shared().context(ctx_lock)?;
    } else {
        file.try_lock().context(ctx_lock)?;
    }
    Ok(LockedFile(file))
}

/// Reads up to `buf.len()` bytes from `file` at `offset`, returning the number
/// of bytes read before EOF.
pub(crate) fn read_at_count(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let Some(cur_offset) = offset.checked_add(filled as u64) else {
            return Err(ErrorKind::InvalidInput.into());
        };
        match file.read_at(&mut buf[filled..], cur_offset) {
            Ok(0) => return Ok(filled),
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

/// Reads `buf.len()` bytes from `file` at `offset`, zero-filling any trailing
/// bytes that lie past EOF.
pub(crate) fn read_at_zero_eof(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    let got = read_at_count(file, buf, offset)?;
    buf[got..].fill(0);
    Ok(())
}

/// Completes reading `buf.len()` bytes at `offset`, assuming `filled` bytes
/// have already been read into `buf[..filled]`, and zero-pads an unaligned
/// trailing sector past EOF.
///
/// The device capacity is the file size rounded up to whole 512-byte
/// sectors, so an in-bounds sector-aligned read covering an unaligned tail
/// legitimately extends up to `SECTOR_SIZE - 1` bytes past EOF. EOF with a
/// full sector or more unread, which includes EOF at the start of the
/// request, remains an [`ErrorKind::UnexpectedEof`] error.
pub(crate) fn read_exact_zero_tail(
    file: &File,
    buf: &mut [u8],
    offset: u64,
    filled: usize,
) -> io::Result<()> {
    if filled >= buf.len() {
        return Ok(());
    }
    let Some(cur_offset) = offset.checked_add(filled as u64) else {
        return Err(ErrorKind::InvalidInput.into());
    };
    let tail = &mut buf[filled..];
    let got = read_at_count(file, tail, cur_offset)?;
    if tail.len() - got >= SECTOR_SIZE {
        return Err(ErrorKind::UnexpectedEof.into());
    }
    tail[got..].fill(0);
    Ok(())
}
