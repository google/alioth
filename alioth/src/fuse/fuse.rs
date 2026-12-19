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

pub mod bindings;
pub mod passthrough;

use std::ffi::{FromBytesUntilNulError, OsStr};
use std::fmt::Debug;
use std::fs::File;
use std::io::{Error as IoError, IoSlice, IoSliceMut};

use alioth_macros::trace_error;
use snafu::Snafu;

use crate::errors::DebugTrace;

use self::bindings::{
    FuseAttrOut, FuseCreateIn, FuseCreateOut, FuseEntryOut, FuseFlushIn, FuseForgetIn,
    FuseGetattrIn, FuseInHeader, FuseInitIn, FuseInitOut, FuseIoctlIn, FuseIoctlOut, FuseOpcode,
    FuseOpenIn, FuseOpenOut, FusePollIn, FusePollOut, FuseReadIn, FuseReleaseIn, FuseRename2In,
    FuseRenameIn, FuseSetupmappingFlag, FuseSetupmappingIn, FuseSyncfsIn, FuseWriteIn,
    FuseWriteOut, LinuxErrno,
};

#[trace_error]
#[derive(Snafu, DebugTrace)]
#[snafu(module, visibility(pub), context(suffix(false)))]
pub enum Error {
    #[snafu(display("Error from OS"), context(false))]
    System { error: std::io::Error },
    #[snafu(display("Node id {id:#x} does not exist"))]
    NodeId { id: u64 },
    #[snafu(display("Invalid C String "), context(false))]
    InvalidCString { error: FromBytesUntilNulError },
    #[snafu(display("Invalid file name {name:?}"))]
    InvalidFileName { name: Box<OsStr> },
    #[snafu(display("Unsupported flag {flag:#x} of {op:?}"))]
    Unsupported { op: FuseOpcode, flag: u32 },
    #[snafu(display("Directory was not opened"))]
    DirNotOpened,
    #[snafu(display("Invalid access mode {mode:#x}"))]
    InvalidAccMode { mode: i32 },
    #[snafu(display("File was not opened"))]
    FileNotOpened,
    #[snafu(display("Invalid file handle"))]
    InvalidFileHandle,
    #[snafu(display("Failed to setup DAX mappings"))]
    DaxMapping {
        source: Box<dyn DebugTrace + Send + Sync + 'static>,
    },
    #[snafu(display("Invalid DAX range: offset {offset:#x}, size {len:#x}"))]
    InvalidDaxRange { offset: u64, len: u64 },
}

impl From<&IoError> for Error {
    fn from(e: &IoError) -> Self {
        let code = e.raw_os_error().unwrap_or(libc::EINVAL);
        IoError::from_raw_os_error(code).into()
    }
}

#[cfg(target_os = "macos")]
fn os_errno(errno: i32) -> LinuxErrno {
    match errno {
        libc::ENOTSUP => LinuxErrno::EOPNOTSUPP,
        libc::EQFULL => LinuxErrno::ENOBUFS,
        libc::EBADEXEC | libc::EBADARCH | libc::ESHLIBVERS | libc::EBADMACHO => LinuxErrno::ENOEXEC,
        libc::ENODATA => LinuxErrno::ENODATA,
        libc::ENOSR => LinuxErrno::ENOSR,
        libc::ENOSTR => LinuxErrno::ENOSTR,
        libc::ETIME => LinuxErrno::ETIME,
        // Non-positive or macOS-only values with no Linux equivalent.
        _ => LinuxErrno::EIO,
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn os_errno(_errno: i32) -> LinuxErrno {
    LinuxErrno::EIO
}

/// Translates a host errno into its Linux value.
#[cfg(not(target_os = "linux"))]
fn linux_errno(errno: i32) -> LinuxErrno {
    match errno {
        libc::EDEADLK => LinuxErrno::EDEADLK,
        libc::EAGAIN | libc::EPROCLIM => LinuxErrno::EAGAIN,
        libc::EINPROGRESS => LinuxErrno::EINPROGRESS,
        libc::EALREADY => LinuxErrno::EALREADY,
        libc::ENOTSOCK => LinuxErrno::ENOTSOCK,
        libc::EDESTADDRREQ => LinuxErrno::EDESTADDRREQ,
        libc::EMSGSIZE => LinuxErrno::EMSGSIZE,
        libc::EPROTOTYPE => LinuxErrno::EPROTOTYPE,
        libc::ENOPROTOOPT => LinuxErrno::ENOPROTOOPT,
        libc::EPROTONOSUPPORT => LinuxErrno::EPROTONOSUPPORT,
        libc::ESOCKTNOSUPPORT => LinuxErrno::ESOCKTNOSUPPORT,
        libc::EOPNOTSUPP => LinuxErrno::EOPNOTSUPP,
        libc::EPFNOSUPPORT => LinuxErrno::EPFNOSUPPORT,
        libc::EAFNOSUPPORT => LinuxErrno::EAFNOSUPPORT,
        libc::EADDRINUSE => LinuxErrno::EADDRINUSE,
        libc::EADDRNOTAVAIL => LinuxErrno::EADDRNOTAVAIL,
        libc::ENETDOWN => LinuxErrno::ENETDOWN,
        libc::ENETUNREACH => LinuxErrno::ENETUNREACH,
        libc::ENETRESET => LinuxErrno::ENETRESET,
        libc::ECONNABORTED => LinuxErrno::ECONNABORTED,
        libc::ECONNRESET => LinuxErrno::ECONNRESET,
        libc::ENOBUFS => LinuxErrno::ENOBUFS,
        libc::EISCONN => LinuxErrno::EISCONN,
        libc::ENOTCONN => LinuxErrno::ENOTCONN,
        libc::ESHUTDOWN => LinuxErrno::ESHUTDOWN,
        libc::ETOOMANYREFS => LinuxErrno::ETOOMANYREFS,
        libc::ETIMEDOUT => LinuxErrno::ETIMEDOUT,
        libc::ECONNREFUSED => LinuxErrno::ECONNREFUSED,
        libc::ELOOP => LinuxErrno::ELOOP,
        libc::ENAMETOOLONG => LinuxErrno::ENAMETOOLONG,
        libc::EHOSTDOWN => LinuxErrno::EHOSTDOWN,
        libc::EHOSTUNREACH => LinuxErrno::EHOSTUNREACH,
        libc::ENOTEMPTY => LinuxErrno::ENOTEMPTY,
        libc::EUSERS => LinuxErrno::EUSERS,
        libc::EDQUOT => LinuxErrno::EDQUOT,
        libc::ESTALE => LinuxErrno::ESTALE,
        libc::EREMOTE => LinuxErrno::EREMOTE,
        libc::ENOLCK => LinuxErrno::ENOLCK,
        libc::ENOSYS => LinuxErrno::ENOSYS,
        libc::EOVERFLOW => LinuxErrno::EOVERFLOW,
        libc::ECANCELED => LinuxErrno::ECANCELED,
        libc::EIDRM => LinuxErrno::EIDRM,
        libc::ENOMSG => LinuxErrno::ENOMSG,
        libc::EILSEQ => LinuxErrno::EILSEQ,
        // Linux reports a missing extended attribute as ENODATA.
        libc::ENOATTR => LinuxErrno::ENODATA,
        libc::EBADMSG => LinuxErrno::EBADMSG,
        libc::EMULTIHOP => LinuxErrno::EMULTIHOP,
        libc::ENOLINK => LinuxErrno::ENOLINK,
        libc::EPROTO => LinuxErrno::EPROTO,
        libc::ENOTRECOVERABLE => LinuxErrno::ENOTRECOVERABLE,
        libc::EOWNERDEAD => LinuxErrno::EOWNERDEAD,
        // The remaining values in EPERM..=ERANGE match Linux.
        libc::EPERM..=libc::ERANGE => LinuxErrno::from(errno),
        _ => os_errno(errno),
    }
}

#[cfg(target_os = "linux")]
fn linux_errno(errno: i32) -> LinuxErrno {
    if errno > 0 {
        LinuxErrno::from(errno)
    } else {
        LinuxErrno::EIO
    }
}

impl Error {
    /// Returns the Linux errno value to put in a FUSE reply.
    pub fn error_code(&self) -> i32 {
        let errno = match self {
            Error::System { error, .. } => {
                error.raw_os_error().map_or(LinuxErrno::EINVAL, linux_errno)
            }
            Error::NodeId { .. } => LinuxErrno::ENOENT,
            Error::InvalidCString { .. } => LinuxErrno::EINVAL,
            Error::InvalidFileName { .. } => LinuxErrno::EINVAL,
            Error::Unsupported { .. } => LinuxErrno::EOPNOTSUPP,
            Error::DirNotOpened { .. } => LinuxErrno::EBADF,
            Error::InvalidAccMode { .. } => LinuxErrno::EINVAL,
            Error::FileNotOpened { .. } => LinuxErrno::EBADF,
            Error::InvalidFileHandle { .. } => LinuxErrno::EBADF,
            Error::DaxMapping { .. } => LinuxErrno::EINVAL,
            Error::InvalidDaxRange { .. } => LinuxErrno::EINVAL,
        };
        errno.raw()
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

macro_rules! fuse_no_impl {
    ($hdr:expr, $in_:expr) => {{
        log::debug!("unimplemented: hdr: {:?}, in: {:?}", $hdr, $in_);
        let err: IoError = IoError::from_raw_os_error(libc::ENOSYS);
        Err(Error::from(err))
    }};
}

macro_rules! fuse_method {
    ($name:ident, & $in_ty:ty, & $in_buf:ty, $out_ty:ty) => {
        fn $name(&mut self, hdr: &FuseInHeader, in_: &$in_ty, _buf: &$in_buf) -> Result<$out_ty> {
            fuse_no_impl!(hdr, in_)
        }
    };
    ($name:ident, & $in_ty:ty, &mut $out_buf:ty) => {
        fn $name(
            &mut self,
            hdr: &FuseInHeader,
            in_: &$in_ty,
            _buf: &mut $out_buf,
        ) -> Result<usize> {
            fuse_no_impl!(hdr, in_)
        }
    };
    ($name:ident, & $in_ty:ty, $out_ty:ty) => {
        fn $name(&mut self, hdr: &FuseInHeader, in_: &$in_ty) -> Result<$out_ty> {
            fuse_no_impl!(hdr, in_)
        }
    };
}

pub trait DaxRegion: Debug + Send + Sync + 'static {
    fn map(
        &self,
        m_offset: u64,
        fd: &File,
        f_offset: u64,
        len: u64,
        flag: FuseSetupmappingFlag,
    ) -> Result<()>;

    fn unmap(&self, m_offset: u64, len: u64) -> Result<()>;
}

pub trait Fuse {
    fuse_method!(init, &FuseInitIn, FuseInitOut);
    fuse_method!(get_attr, &FuseGetattrIn, FuseAttrOut);
    fuse_method!(open, &FuseOpenIn, FuseOpenOut);
    fuse_method!(open_dir, &FuseOpenIn, FuseOpenOut);
    fuse_method!(read_dir, &FuseReadIn, &mut [IoSliceMut]);
    fuse_method!(release_dir, &FuseReleaseIn, ());
    fuse_method!(lookup, &[u8], FuseEntryOut);
    fuse_method!(forget, &FuseForgetIn, ());
    fuse_method!(read, &FuseReadIn, &mut [IoSliceMut]);
    fuse_method!(poll, &FusePollIn, FusePollOut);
    fuse_method!(flush, &FuseFlushIn, ());
    fuse_method!(release, &FuseReleaseIn, ());
    fuse_method!(syncfs, &FuseSyncfsIn, ());
    fuse_method!(ioctl, &FuseIoctlIn, FuseIoctlOut);
    fuse_method!(get_xattr, &[u8], &mut [IoSliceMut]);
    fuse_method!(set_xattr, &[u8], ());
    fuse_method!(create, &FuseCreateIn, &[u8], FuseCreateOut);
    fuse_method!(write, &FuseWriteIn, &[IoSlice], FuseWriteOut);
    fuse_method!(unlink, &[u8], ());
    fuse_method!(rmdir, &[u8], ());
    fuse_method!(rename, &FuseRenameIn, &[u8], ());
    fuse_method!(rename2, &FuseRename2In, &[u8], ());
    fuse_method!(setup_mapping, &FuseSetupmappingIn, ());
    fuse_method!(remove_mapping, &[u8], ());
    fn set_dax_region(&mut self, dax_region: Box<dyn DaxRegion>);
}

#[cfg(test)]
#[path = "fuse_test.rs"]
mod tests;
