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

use std::io::Error as IoError;

#[cfg(target_os = "linux")]
use crate::fuse::bindings::LinuxOpenFlag;
use crate::fuse::bindings::{FuseOpcode, LinuxErrno};
use crate::fuse::{Error, error};

#[test]
fn test_error_code_non_os_and_boundary() {
    // Non-OS variants report Linux errno values directly (EOPNOTSUPP is 95 on
    // Linux vs 102 on macOS).
    assert_eq!(
        error::Unsupported {
            op: FuseOpcode::RENAME2,
            flag: 1u32,
        }
        .build()
        .error_code(),
        LinuxErrno::EOPNOTSUPP.raw()
    );
    assert_eq!(
        error::InvalidFileHandle.build().error_code(),
        LinuxErrno::EBADF.raw()
    );
    assert_eq!(
        error::NodeId { id: 1u64 }.build().error_code(),
        LinuxErrno::ENOENT.raw()
    );

    // Non-OS io::Error falls back to EINVAL; non-positive raw OS error codes
    // fall back to EIO so FUSE replies never carry 0 or a positive error.
    assert_eq!(
        Error::from(IoError::other("synthetic")).error_code(),
        LinuxErrno::EINVAL.raw()
    );
    for invalid in [0, -1, i32::MIN] {
        let err = Error::from(IoError::from_raw_os_error(invalid));
        assert_eq!(err.error_code(), LinuxErrno::EIO.raw(), "errno {invalid}");
    }
}

#[test]
#[cfg(target_os = "macos")]
fn test_error_code_translates_macos_errno() {
    for (host, linux) in [
        (libc::EPERM, LinuxErrno::EPERM),
        (libc::ENOENT, LinuxErrno::ENOENT),
        (libc::EBADF, LinuxErrno::EBADF),
        (libc::EINVAL, LinuxErrno::EINVAL),
        (libc::ERANGE, LinuxErrno::ERANGE),
        (libc::EDEADLK, LinuxErrno::EDEADLK),
        (libc::EAGAIN, LinuxErrno::EAGAIN),
        (libc::EPROCLIM, LinuxErrno::EAGAIN),
        (libc::EINPROGRESS, LinuxErrno::EINPROGRESS),
        (libc::EALREADY, LinuxErrno::EALREADY),
        (libc::ENOTSOCK, LinuxErrno::ENOTSOCK),
        (libc::EDESTADDRREQ, LinuxErrno::EDESTADDRREQ),
        (libc::EMSGSIZE, LinuxErrno::EMSGSIZE),
        (libc::EPROTOTYPE, LinuxErrno::EPROTOTYPE),
        (libc::ENOPROTOOPT, LinuxErrno::ENOPROTOOPT),
        (libc::EPROTONOSUPPORT, LinuxErrno::EPROTONOSUPPORT),
        (libc::ESOCKTNOSUPPORT, LinuxErrno::ESOCKTNOSUPPORT),
        (libc::ENOTSUP, LinuxErrno::EOPNOTSUPP),
        (libc::EOPNOTSUPP, LinuxErrno::EOPNOTSUPP),
        (libc::EPFNOSUPPORT, LinuxErrno::EPFNOSUPPORT),
        (libc::EAFNOSUPPORT, LinuxErrno::EAFNOSUPPORT),
        (libc::EADDRINUSE, LinuxErrno::EADDRINUSE),
        (libc::EADDRNOTAVAIL, LinuxErrno::EADDRNOTAVAIL),
        (libc::ENETDOWN, LinuxErrno::ENETDOWN),
        (libc::ENETUNREACH, LinuxErrno::ENETUNREACH),
        (libc::ENETRESET, LinuxErrno::ENETRESET),
        (libc::ECONNABORTED, LinuxErrno::ECONNABORTED),
        (libc::ECONNRESET, LinuxErrno::ECONNRESET),
        (libc::ENOBUFS, LinuxErrno::ENOBUFS),
        (libc::EQFULL, LinuxErrno::ENOBUFS),
        (libc::EISCONN, LinuxErrno::EISCONN),
        (libc::ENOTCONN, LinuxErrno::ENOTCONN),
        (libc::ESHUTDOWN, LinuxErrno::ESHUTDOWN),
        (libc::ETOOMANYREFS, LinuxErrno::ETOOMANYREFS),
        (libc::ETIMEDOUT, LinuxErrno::ETIMEDOUT),
        (libc::ECONNREFUSED, LinuxErrno::ECONNREFUSED),
        (libc::ELOOP, LinuxErrno::ELOOP),
        (libc::ENAMETOOLONG, LinuxErrno::ENAMETOOLONG),
        (libc::EHOSTDOWN, LinuxErrno::EHOSTDOWN),
        (libc::EHOSTUNREACH, LinuxErrno::EHOSTUNREACH),
        (libc::ENOTEMPTY, LinuxErrno::ENOTEMPTY),
        (libc::EUSERS, LinuxErrno::EUSERS),
        (libc::EDQUOT, LinuxErrno::EDQUOT),
        (libc::ESTALE, LinuxErrno::ESTALE),
        (libc::EREMOTE, LinuxErrno::EREMOTE),
        (libc::ENOLCK, LinuxErrno::ENOLCK),
        (libc::ENOSYS, LinuxErrno::ENOSYS),
        (libc::EOVERFLOW, LinuxErrno::EOVERFLOW),
        (libc::EBADEXEC, LinuxErrno::ENOEXEC),
        (libc::EBADARCH, LinuxErrno::ENOEXEC),
        (libc::ESHLIBVERS, LinuxErrno::ENOEXEC),
        (libc::EBADMACHO, LinuxErrno::ENOEXEC),
        (libc::ECANCELED, LinuxErrno::ECANCELED),
        (libc::EIDRM, LinuxErrno::EIDRM),
        (libc::ENOMSG, LinuxErrno::ENOMSG),
        (libc::EILSEQ, LinuxErrno::EILSEQ),
        (libc::ENOATTR, LinuxErrno::ENODATA),
        (libc::ENODATA, LinuxErrno::ENODATA),
        (libc::EBADMSG, LinuxErrno::EBADMSG),
        (libc::EMULTIHOP, LinuxErrno::EMULTIHOP),
        (libc::ENOLINK, LinuxErrno::ENOLINK),
        (libc::ENOSR, LinuxErrno::ENOSR),
        (libc::ENOSTR, LinuxErrno::ENOSTR),
        (libc::EPROTO, LinuxErrno::EPROTO),
        (libc::ETIME, LinuxErrno::ETIME),
        (libc::ENOTRECOVERABLE, LinuxErrno::ENOTRECOVERABLE),
        (libc::EOWNERDEAD, LinuxErrno::EOWNERDEAD),
        // No Linux equivalent.
        (libc::EAUTH, LinuxErrno::EIO),
    ] {
        let err = Error::from(IoError::from_raw_os_error(host));
        assert_eq!(err.error_code(), linux.raw(), "host errno {host}");
    }
}

#[test]
#[cfg(target_os = "linux")]
fn test_linux_errno_constants_match_host() {
    for (expected, defined) in [
        (libc::EPERM, LinuxErrno::EPERM),
        (libc::ENOENT, LinuxErrno::ENOENT),
        (libc::ESRCH, LinuxErrno::ESRCH),
        (libc::EINTR, LinuxErrno::EINTR),
        (libc::EIO, LinuxErrno::EIO),
        (libc::ENXIO, LinuxErrno::ENXIO),
        (libc::E2BIG, LinuxErrno::E2BIG),
        (libc::ENOEXEC, LinuxErrno::ENOEXEC),
        (libc::EBADF, LinuxErrno::EBADF),
        (libc::ECHILD, LinuxErrno::ECHILD),
        (libc::EAGAIN, LinuxErrno::EAGAIN),
        (libc::ENOMEM, LinuxErrno::ENOMEM),
        (libc::EACCES, LinuxErrno::EACCES),
        (libc::EFAULT, LinuxErrno::EFAULT),
        (libc::ENOTBLK, LinuxErrno::ENOTBLK),
        (libc::EBUSY, LinuxErrno::EBUSY),
        (libc::EEXIST, LinuxErrno::EEXIST),
        (libc::EXDEV, LinuxErrno::EXDEV),
        (libc::ENODEV, LinuxErrno::ENODEV),
        (libc::ENOTDIR, LinuxErrno::ENOTDIR),
        (libc::EISDIR, LinuxErrno::EISDIR),
        (libc::EINVAL, LinuxErrno::EINVAL),
        (libc::ENFILE, LinuxErrno::ENFILE),
        (libc::EMFILE, LinuxErrno::EMFILE),
        (libc::ENOTTY, LinuxErrno::ENOTTY),
        (libc::ETXTBSY, LinuxErrno::ETXTBSY),
        (libc::EFBIG, LinuxErrno::EFBIG),
        (libc::ENOSPC, LinuxErrno::ENOSPC),
        (libc::ESPIPE, LinuxErrno::ESPIPE),
        (libc::EROFS, LinuxErrno::EROFS),
        (libc::EMLINK, LinuxErrno::EMLINK),
        (libc::EPIPE, LinuxErrno::EPIPE),
        (libc::EDOM, LinuxErrno::EDOM),
        (libc::ERANGE, LinuxErrno::ERANGE),
        (libc::EDEADLK, LinuxErrno::EDEADLK),
        (libc::ENAMETOOLONG, LinuxErrno::ENAMETOOLONG),
        (libc::ENOLCK, LinuxErrno::ENOLCK),
        (libc::ENOSYS, LinuxErrno::ENOSYS),
        (libc::ENOTEMPTY, LinuxErrno::ENOTEMPTY),
        (libc::ELOOP, LinuxErrno::ELOOP),
        (libc::ENOMSG, LinuxErrno::ENOMSG),
        (libc::EIDRM, LinuxErrno::EIDRM),
        (libc::ENOSTR, LinuxErrno::ENOSTR),
        (libc::ENODATA, LinuxErrno::ENODATA),
        (libc::ETIME, LinuxErrno::ETIME),
        (libc::ENOSR, LinuxErrno::ENOSR),
        (libc::EREMOTE, LinuxErrno::EREMOTE),
        (libc::ENOLINK, LinuxErrno::ENOLINK),
        (libc::EPROTO, LinuxErrno::EPROTO),
        (libc::EMULTIHOP, LinuxErrno::EMULTIHOP),
        (libc::EBADMSG, LinuxErrno::EBADMSG),
        (libc::EOVERFLOW, LinuxErrno::EOVERFLOW),
        (libc::EILSEQ, LinuxErrno::EILSEQ),
        (libc::EUSERS, LinuxErrno::EUSERS),
        (libc::ENOTSOCK, LinuxErrno::ENOTSOCK),
        (libc::EDESTADDRREQ, LinuxErrno::EDESTADDRREQ),
        (libc::EMSGSIZE, LinuxErrno::EMSGSIZE),
        (libc::EPROTOTYPE, LinuxErrno::EPROTOTYPE),
        (libc::ENOPROTOOPT, LinuxErrno::ENOPROTOOPT),
        (libc::EPROTONOSUPPORT, LinuxErrno::EPROTONOSUPPORT),
        (libc::ESOCKTNOSUPPORT, LinuxErrno::ESOCKTNOSUPPORT),
        (libc::EOPNOTSUPP, LinuxErrno::EOPNOTSUPP),
        (libc::EPFNOSUPPORT, LinuxErrno::EPFNOSUPPORT),
        (libc::EAFNOSUPPORT, LinuxErrno::EAFNOSUPPORT),
        (libc::EADDRINUSE, LinuxErrno::EADDRINUSE),
        (libc::EADDRNOTAVAIL, LinuxErrno::EADDRNOTAVAIL),
        (libc::ENETDOWN, LinuxErrno::ENETDOWN),
        (libc::ENETUNREACH, LinuxErrno::ENETUNREACH),
        (libc::ENETRESET, LinuxErrno::ENETRESET),
        (libc::ECONNABORTED, LinuxErrno::ECONNABORTED),
        (libc::ECONNRESET, LinuxErrno::ECONNRESET),
        (libc::ENOBUFS, LinuxErrno::ENOBUFS),
        (libc::EISCONN, LinuxErrno::EISCONN),
        (libc::ENOTCONN, LinuxErrno::ENOTCONN),
        (libc::ESHUTDOWN, LinuxErrno::ESHUTDOWN),
        (libc::ETOOMANYREFS, LinuxErrno::ETOOMANYREFS),
        (libc::ETIMEDOUT, LinuxErrno::ETIMEDOUT),
        (libc::ECONNREFUSED, LinuxErrno::ECONNREFUSED),
        (libc::EHOSTDOWN, LinuxErrno::EHOSTDOWN),
        (libc::EHOSTUNREACH, LinuxErrno::EHOSTUNREACH),
        (libc::EALREADY, LinuxErrno::EALREADY),
        (libc::EINPROGRESS, LinuxErrno::EINPROGRESS),
        (libc::ESTALE, LinuxErrno::ESTALE),
        (libc::EDQUOT, LinuxErrno::EDQUOT),
        (libc::ECANCELED, LinuxErrno::ECANCELED),
        (libc::EOWNERDEAD, LinuxErrno::EOWNERDEAD),
        (libc::ENOTRECOVERABLE, LinuxErrno::ENOTRECOVERABLE),
    ] {
        assert_eq!(defined.raw(), expected, "mismatch for {defined:?}");
        let err = Error::from(IoError::from_raw_os_error(expected));
        assert_eq!(err.error_code(), expected, "passthrough for {defined:?}");
    }
}

#[test]
#[cfg(target_os = "linux")]
fn test_linux_open_flag_constants_match_host() {
    for (expected, defined) in [
        (libc::O_CREAT, LinuxOpenFlag::CREAT),
        (libc::O_EXCL, LinuxOpenFlag::EXCL),
        (libc::O_TRUNC, LinuxOpenFlag::TRUNC),
        (libc::O_APPEND, LinuxOpenFlag::APPEND),
        (libc::O_NONBLOCK, LinuxOpenFlag::NONBLOCK),
        (libc::O_DSYNC, LinuxOpenFlag::DSYNC),
        (libc::O_SYNC, LinuxOpenFlag::SYNC),
    ] {
        assert_eq!(defined.bits(), expected, "mismatch for {defined:?}");
    }
}
