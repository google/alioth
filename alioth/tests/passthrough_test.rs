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

use std::collections::HashMap;
use std::ffi::{CString, OsStr};
use std::fs::{self, File};
use std::io::{IoSlice, IoSliceMut, Read};
use std::os::unix;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::slice;

use alioth::fuse::bindings::{
    FUSE_KERNEL_MINOR_VERSION, FUSE_KERNEL_VERSION, FUSE_ROOT_ID, FuseCreateIn, FuseDirent,
    FuseDirentType, FuseFlushIn, FuseForgetIn, FuseGetattrFlag, FuseGetattrIn, FuseInHeader,
    FuseInitIn, FuseIoctlIn, FuseOpcode, FuseOpenIn, FusePollIn, FuseReadIn, FuseReleaseIn,
    FuseRemovemappingIn, FuseRemovemappingOne, FuseRename2In, FuseRenameIn, FuseSetupmappingFlag,
    FuseSetupmappingIn, FuseSyncfsIn, FuseWriteIn, LinuxErrno, LinuxOpenFlag, RenameFlag,
};
use alioth::fuse::passthrough::Passthrough;
use alioth::fuse::{Error, Fuse};
use alioth::mem::mapped::ArcMemPages;
use assert_matches::assert_matches;
use libc::{_SC_PAGESIZE, PROT_NONE, sysconf};
use rstest::rstest;
use tempfile::TempDir;
use zerocopy::{FromBytes, IntoBytes};

const NUM_FILES: usize = 6;
// 24-byte FuseDirent + "file<N>" (5 bytes) padded to 8
const DIRENT_SIZE: usize = 32;

fn hdr(opcode: FuseOpcode) -> FuseInHeader {
    FuseInHeader {
        len: 0,
        opcode,
        unique: 0,
        nodeid: FUSE_ROOT_ID,
        uid: 0,
        gid: 0,
        pid: 0,
        total_extlen: 0,
        padding: 0,
    }
}

fn create_files(dir: &TempDir) -> Vec<String> {
    (0..NUM_FILES)
        .map(|i| {
            let name = format!("file{i}");
            File::create(dir.path().join(&name)).unwrap();
            name
        })
        .collect()
}

/// Parses dirents from a contiguous reply buffer of length `buf.len()`.
fn parse_dirents(mut buf: &[u8]) -> (Vec<String>, Vec<u64>) {
    let mut names = vec![];
    let mut offs = vec![];
    while !buf.is_empty() {
        let (dirent, rest) = FuseDirent::ref_from_prefix(buf).unwrap();
        let namelen = dirent.namelen as usize;
        assert!(namelen > 0);
        assert_eq!(dirent.type_, FuseDirentType::REG);
        let aligned_namelen = (namelen + 7) & !7;
        assert_eq!(
            &rest[namelen..aligned_namelen],
            &[0u8; 8][..aligned_namelen - namelen]
        );
        names.push(String::from_utf8(rest[..namelen].to_vec()).unwrap());
        offs.push(dirent.off);
        buf = &rest[aligned_namelen..];
    }
    (names, offs)
}

fn read_dir(dir: &TempDir, slice_lens: &[usize]) -> (usize, Vec<String>) {
    let mut fs = Passthrough::new(dir.path().into()).unwrap();
    let open = fs
        .open_dir(&hdr(FuseOpcode::OPENDIR), &FuseOpenIn::default())
        .unwrap();

    let mut storage: Vec<Vec<u8>> = slice_lens.iter().map(|&len| vec![0u8; len]).collect();
    let mut slices: Vec<IoSliceMut> = storage.iter_mut().map(|b| IoSliceMut::new(b)).collect();
    let total = fs
        .read_dir(
            &hdr(FuseOpcode::READDIR),
            &FuseReadIn {
                fh: open.fh,
                ..Default::default()
            },
            &mut slices,
        )
        .unwrap();

    let flat: Vec<u8> = storage.iter().flatten().copied().collect();
    assert!(flat[total..].iter().all(|&b| b == 0));
    let (mut names, offs) = parse_dirents(&flat[..total]);
    assert_eq!(offs, (1..=offs.len() as u64).collect::<Vec<_>>());
    names.sort();
    (total, names)
}

#[test]
fn read_dir_single_buffer_test() {
    let dir = TempDir::new().unwrap();
    let expected = create_files(&dir);
    let (total, names) = read_dir(&dir, &[4096]);
    assert_eq!(total, NUM_FILES * DIRENT_SIZE);
    assert_eq!(names, expected);
}

#[test]
fn read_dir_multiple_buffers_test() {
    let dir = TempDir::new().unwrap();
    let expected = create_files(&dir);
    let (total, names) = read_dir(&dir, &[64, 64, 64]);
    assert_eq!(total, NUM_FILES * DIRENT_SIZE);
    assert_eq!(names, expected);
}

#[test]
fn read_dir_straddles_buffer_boundary_test() {
    // A 40-byte buffer fits one 32-byte dirent and the first 8 bytes of the
    // next dirent, whose remaining 24 bytes spill into the following buffer.
    let dir = TempDir::new().unwrap();
    let expected = create_files(&dir);
    let (total, names) = read_dir(&dir, &[40; NUM_FILES]);
    assert_eq!(total, NUM_FILES * DIRENT_SIZE);
    assert_eq!(names, expected);
}

#[test]
fn read_dir_stops_when_buffers_full_test() {
    let dir = TempDir::new().unwrap();
    let expected = create_files(&dir);
    let (total, names) = read_dir(&dir, &[50, 50, 40]);
    assert_eq!(total, 4 * DIRENT_SIZE);
    assert_eq!(names.len(), 4);
    assert!(names.iter().all(|n| expected.contains(n)));
}

/// Creates a file for reading and writing, truncating it if it exists.
const CREATE_IN: FuseCreateIn = FuseCreateIn {
    flags: (libc::O_RDWR | LinuxOpenFlag::CREAT.bits() | LinuxOpenFlag::TRUNC.bits()) as u32,
    mode: 0o644,
    umask: 0,
    open_flags: 0,
};

/// A shared directory `share`, and its sibling `outside`, which must not be
/// accessible through `share`.
struct Dirs {
    _tmp: TempDir,
    share: Box<Path>,
    outside: Box<Path>,
}

impl Dirs {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let share: Box<Path> = tmp.path().join("share").into();
        let outside: Box<Path> = tmp.path().join("outside").into();
        fs::create_dir(&share).unwrap();
        fs::create_dir(&outside).unwrap();
        Dirs {
            _tmp: tmp,
            share,
            outside,
        }
    }

    fn passthrough(&self) -> Passthrough {
        Passthrough::new(self.share.clone()).unwrap()
    }
}

fn c_name(name: impl AsRef<OsStr>) -> Vec<u8> {
    let name = CString::new(name.as_ref().as_bytes()).unwrap();
    name.into_bytes_with_nul()
}

#[rstest]
#[case::empty("")]
#[case::dot(".")]
#[case::dot_dot("..")]
#[case::parent("../outside/file")]
#[case::separator("dir/file")]
fn lookup_invalid_name_test(#[case] name: &str) {
    let dirs = Dirs::new();
    fs::create_dir(dirs.share.join("dir")).unwrap();
    File::create(dirs.share.join("dir/file")).unwrap();
    File::create(dirs.outside.join("file")).unwrap();

    let mut fuse = dirs.passthrough();
    let err = fuse
        .lookup(&hdr(FuseOpcode::LOOKUP), &c_name(name))
        .unwrap_err();
    assert_matches!(err, Error::InvalidFileName { .. });
    assert_eq!(err.error_code(), LinuxErrno::EINVAL.raw());
}

#[rstest]
#[case::hidden(".hidden")]
#[case::dots("...")]
#[case::inner_dots("a..b")]
fn lookup_valid_name_test(#[case] name: &str) {
    let dirs = Dirs::new();
    File::create(dirs.share.join(name)).unwrap();

    let mut fuse = dirs.passthrough();
    let ret = fuse.lookup(&hdr(FuseOpcode::LOOKUP), &c_name(name));
    assert_matches!(ret, Ok(_));
}

#[test]
fn create_outside_test() {
    let dirs = Dirs::new();

    let mut fuse = dirs.passthrough();
    let name = c_name("../outside/file");
    let ret = fuse.create(&hdr(FuseOpcode::CREATE), &CREATE_IN, &name);
    assert_matches!(ret, Err(Error::InvalidFileName { .. }));
    assert!(!dirs.outside.join("file").exists());
}

#[test]
fn unlink_outside_test() {
    let dirs = Dirs::new();
    let file = dirs.outside.join("file");
    File::create(&file).unwrap();

    let mut fuse = dirs.passthrough();
    let ret = fuse.unlink(&hdr(FuseOpcode::UNLINK), &c_name(&file));
    assert_matches!(ret, Err(Error::InvalidFileName { .. }));
    assert!(file.exists());
}

#[test]
fn rmdir_share_test() {
    let dirs = Dirs::new();

    let mut fuse = dirs.passthrough();
    let ret = fuse.rmdir(&hdr(FuseOpcode::RMDIR), &c_name(""));
    assert_matches!(ret, Err(Error::InvalidFileName { .. }));
    assert!(dirs.share.exists());
}

#[rstest]
#[case::from_outside("../outside/file", "file")]
#[case::to_outside("file", "../outside/file")]
fn rename_outside_test(#[case] src: &str, #[case] dst: &str) {
    let dirs = Dirs::new();
    fs::write(dirs.share.join("file"), "share").unwrap();
    fs::write(dirs.outside.join("file"), "outside").unwrap();

    let mut fuse = dirs.passthrough();
    let in_ = FuseRenameIn {
        newdir: FUSE_ROOT_ID,
    };
    let names = [c_name(src), c_name(dst)].concat();
    let ret = fuse.rename(&hdr(FuseOpcode::RENAME), &in_, &names);
    assert_matches!(ret, Err(Error::InvalidFileName { .. }));

    let share = fs::read_to_string(dirs.share.join("file")).unwrap();
    assert_eq!(share, "share");
    let outside = fs::read_to_string(dirs.outside.join("file")).unwrap();
    assert_eq!(outside, "outside");
}

#[rstest]
#[case::file(false)]
#[case::symlink(true)]
fn create_test(#[case] symlink: bool) {
    let dirs = Dirs::new();
    let target = dirs.outside.join("file");
    fs::write(&target, "outside").unwrap();
    let file = dirs.share.join("file");
    if symlink {
        unix::fs::symlink(&target, &file).unwrap();
    }

    let mut fuse = dirs.passthrough();
    let ret = fuse.create(&hdr(FuseOpcode::CREATE), &CREATE_IN, &c_name("file"));
    if symlink {
        assert_eq!(ret.unwrap_err().error_code(), LinuxErrno::ELOOP.raw());
    } else {
        assert_matches!(ret, Ok(_));
        assert!(file.is_file());
    }
    assert_eq!(fs::read_to_string(target).unwrap(), "outside");
}

#[rstest]
#[case::file(false)]
#[case::symlink(true)]
fn open_test(#[case] symlink: bool) {
    let dirs = Dirs::new();
    let target = dirs.outside.join("file");
    fs::write(&target, "outside").unwrap();
    let file = dirs.share.join("file");
    fs::write(&file, "share").unwrap();

    let mut fuse = dirs.passthrough();
    let entry = fuse
        .lookup(&hdr(FuseOpcode::LOOKUP), &c_name("file"))
        .unwrap();
    if symlink {
        // The file is replaced with a symbolic link after the lookup.
        fs::remove_file(&file).unwrap();
        unix::fs::symlink(&target, &file).unwrap();
    }

    let open_hdr = FuseInHeader {
        nodeid: entry.nodeid,
        ..hdr(FuseOpcode::OPEN)
    };
    let in_ = FuseOpenIn {
        flags: (libc::O_RDWR | LinuxOpenFlag::TRUNC.bits()) as u32,
        open_flags: 0,
    };
    let ret = fuse.open(&open_hdr, &in_);
    if symlink {
        assert_eq!(ret.unwrap_err().error_code(), LinuxErrno::ELOOP.raw());
    } else {
        assert_matches!(ret, Ok(_));
        assert_eq!(fs::read_to_string(file).unwrap(), "");
    }
    assert_eq!(fs::read_to_string(target).unwrap(), "outside");
}

#[rstest]
#[case::create(LinuxOpenFlag::CREAT)]
#[case::append(LinuxOpenFlag::CREAT | LinuxOpenFlag::APPEND)]
#[case::exclusive(LinuxOpenFlag::CREAT | LinuxOpenFlag::EXCL)]
fn create_new_file_test(#[case] flag: LinuxOpenFlag) {
    let dirs = Dirs::new();

    let mut fuse = dirs.passthrough();
    let in_ = FuseCreateIn {
        flags: (libc::O_WRONLY | flag.bits()) as u32,
        ..CREATE_IN
    };
    let ret = fuse.create(&hdr(FuseOpcode::CREATE), &in_, &c_name("file"));
    assert_matches!(ret, Ok(_));
    assert!(dirs.share.join("file").is_file());
}

#[rstest]
// The value of Linux's O_NONBLOCK is O_EXCL on macOS.
#[case::nonblock(LinuxOpenFlag::CREAT | LinuxOpenFlag::NONBLOCK, None)]
#[case::exclusive(LinuxOpenFlag::CREAT | LinuxOpenFlag::EXCL, Some(LinuxErrno::EEXIST.raw()))]
fn create_existing_file_test(#[case] flag: LinuxOpenFlag, #[case] error: Option<i32>) {
    let dirs = Dirs::new();
    let file = dirs.share.join("file");
    fs::write(&file, "share").unwrap();

    let mut fuse = dirs.passthrough();
    let in_ = FuseCreateIn {
        flags: (libc::O_WRONLY | flag.bits()) as u32,
        ..CREATE_IN
    };
    let ret = fuse.create(&hdr(FuseOpcode::CREATE), &in_, &c_name("file"));
    assert_eq!(ret.err().map(|e| e.error_code()), error);
    assert_eq!(fs::read_to_string(file).unwrap(), "share");
}

/// Opens `share/file` for writing, returns its node id and file handle.
fn open_file(fuse: &mut Passthrough, flag: LinuxOpenFlag) -> (u64, u64) {
    let entry = fuse
        .lookup(&hdr(FuseOpcode::LOOKUP), &c_name("file"))
        .unwrap();
    let open_hdr = FuseInHeader {
        nodeid: entry.nodeid,
        ..hdr(FuseOpcode::OPEN)
    };
    let in_ = FuseOpenIn {
        flags: (libc::O_WRONLY | flag.bits()) as u32,
        open_flags: 0,
    };
    (entry.nodeid, fuse.open(&open_hdr, &in_).unwrap().fh)
}

#[test]
fn open_append_test() {
    let dirs = Dirs::new();
    let file = dirs.share.join("file");
    fs::write(&file, "old,").unwrap();

    let mut fuse = dirs.passthrough();
    let (nodeid, fh) = open_file(&mut fuse, LinuxOpenFlag::APPEND);
    let write_hdr = FuseInHeader {
        nodeid,
        ..hdr(FuseOpcode::WRITE)
    };
    let in_ = FuseWriteIn {
        fh,
        ..Default::default()
    };
    fuse.write(&write_hdr, &in_, &[IoSlice::new(b"new")])
        .unwrap();
    assert_eq!(fs::read_to_string(file).unwrap(), "old,new");
}

#[rstest]
#[case::dsync(LinuxOpenFlag::DSYNC, libc::O_DSYNC)]
#[case::sync(LinuxOpenFlag::SYNC, libc::O_SYNC)]
fn open_sync_test(#[case] flag: LinuxOpenFlag, #[case] expected: i32) {
    let dirs = Dirs::new();
    File::create(dirs.share.join("file")).unwrap();

    let mut fuse = dirs.passthrough();
    let (_, fh) = open_file(&mut fuse, flag);
    // The file handle of the passthrough is the host file descriptor.
    let host_flags = unsafe { libc::fcntl(fh as i32, libc::F_GETFL) };
    assert_ne!(host_flags, -1);
    assert_eq!(host_flags & (libc::O_SYNC | libc::O_DSYNC), expected);
}

#[test]
fn read_dir_types_eof_and_release_test() {
    let dir = TempDir::new().unwrap();
    File::create(dir.path().join("reg")).unwrap();
    fs::create_dir(dir.path().join("sub")).unwrap();
    unix::fs::symlink("reg", dir.path().join("lnk")).unwrap();
    let _sock = UnixListener::bind(dir.path().join("sock")).unwrap();
    let fifo_c = CString::new(dir.path().join("pipe").as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);

    let mut fuse = Passthrough::new(dir.path().into()).unwrap();

    // Reading directory before open_dir returns DirNotOpened (EBADF).
    let mut buf = [0u8; 4096];
    let err = fuse
        .read_dir(
            &hdr(FuseOpcode::READDIR),
            &FuseReadIn::default(),
            &mut [IoSliceMut::new(&mut buf)],
        )
        .unwrap_err();
    assert_matches!(err, Error::DirNotOpened { .. });
    assert_eq!(err.error_code(), LinuxErrno::EBADF.raw());

    let open = fuse
        .open_dir(&hdr(FuseOpcode::OPENDIR), &FuseOpenIn::default())
        .unwrap();
    let read_in = FuseReadIn {
        fh: open.fh,
        ..Default::default()
    };
    let n = fuse
        .read_dir(
            &hdr(FuseOpcode::READDIR),
            &read_in,
            &mut [IoSliceMut::new(&mut buf)],
        )
        .unwrap();

    let mut types = HashMap::new();
    let mut cur = &buf[..n];
    let mut last_off = 0;
    while !cur.is_empty() {
        let (dirent, rest) = FuseDirent::ref_from_prefix(cur).unwrap();
        let namelen = dirent.namelen as usize;
        let name = std::str::from_utf8(&rest[..namelen]).unwrap().to_owned();
        types.insert(name, dirent.type_);
        last_off = dirent.off;
        cur = &rest[(namelen + 7) & !7..];
    }
    assert_eq!(
        types,
        HashMap::from([
            ("reg".to_owned(), FuseDirentType::REG),
            ("sub".to_owned(), FuseDirentType::DIR),
            ("lnk".to_owned(), FuseDirentType::LNK),
            ("sock".to_owned(), FuseDirentType::SOCK),
            ("pipe".to_owned(), FuseDirentType::FIFO),
        ])
    );

    // Reading again at EOF returns 0 bytes.
    let eof_in = FuseReadIn {
        fh: open.fh,
        offset: last_off,
        ..Default::default()
    };
    assert_eq!(
        fuse.read_dir(
            &hdr(FuseOpcode::READDIR),
            &eof_in,
            &mut [IoSliceMut::new(&mut buf)],
        )
        .unwrap(),
        0
    );

    // After release_dir, subsequent read_dir returns DirNotOpened.
    fuse.release_dir(
        &hdr(FuseOpcode::RELEASEDIR),
        &FuseReleaseIn {
            fh: open.fh,
            ..Default::default()
        },
    )
    .unwrap();
    assert_matches!(
        fuse.read_dir(
            &hdr(FuseOpcode::READDIR),
            &read_in,
            &mut [IoSliceMut::new(&mut buf)],
        ),
        Err(Error::DirNotOpened { .. })
    );
}

#[test]
fn init_and_default_unimplemented_ops_test() {
    let dirs = Dirs::new();
    let mut fuse = dirs.passthrough();

    let out = fuse
        .init(
            &hdr(FuseOpcode::INIT),
            &FuseInitIn {
                major: FUSE_KERNEL_VERSION,
                minor: FUSE_KERNEL_MINOR_VERSION,
                max_readahead: 128 * 1024,
                flags: 0,
                flags2: 0,
                unused: [0; 11],
            },
        )
        .unwrap();
    assert_eq!(out.major, FUSE_KERNEL_VERSION);
    assert_eq!(out.minor, FUSE_KERNEL_MINOR_VERSION);
    assert_eq!(out.max_readahead, 128 * 1024);
    assert_eq!(out.max_write, 1 << 20);
    assert_eq!(out.max_pages, 256);

    // Default Fuse trait methods report ENOSYS.
    let err = fuse
        .poll(&hdr(FuseOpcode::POLL), &FusePollIn::default())
        .unwrap_err();
    assert_eq!(err.error_code(), LinuxErrno::ENOSYS.raw());
    let err = fuse
        .ioctl(&hdr(FuseOpcode::IOCTL), &FuseIoctlIn::default())
        .unwrap_err();
    assert_eq!(err.error_code(), LinuxErrno::ENOSYS.raw());
    let mut xbuf = [0u8; 16];
    let err = fuse
        .get_xattr(
            &hdr(FuseOpcode::GETXATTR),
            b"user.test\0",
            &mut [IoSliceMut::new(&mut xbuf)],
        )
        .unwrap_err();
    assert_eq!(err.error_code(), LinuxErrno::ENOSYS.raw());
    let err = fuse
        .set_xattr(&hdr(FuseOpcode::SETXATTR), b"user.test\0val")
        .unwrap_err();
    assert_eq!(err.error_code(), LinuxErrno::ENOSYS.raw());
}

#[test]
fn lookup_refcount_forget_and_getattr_test() {
    let dirs = Dirs::new();
    let file = dirs.share.join("hello.txt");
    fs::write(&file, "12345").unwrap();
    let mut fuse = dirs.passthrough();

    // Missing NUL terminator fails with InvalidCString (EINVAL).
    let err = fuse
        .lookup(&hdr(FuseOpcode::LOOKUP), b"hello.txt")
        .unwrap_err();
    assert_matches!(err, Error::InvalidCString { .. });
    assert_eq!(err.error_code(), LinuxErrno::EINVAL.raw());

    // Repeated lookup returns the same nodeid and increments refcount.
    let e1 = fuse
        .lookup(&hdr(FuseOpcode::LOOKUP), &c_name("hello.txt"))
        .unwrap();
    let e2 = fuse
        .lookup(&hdr(FuseOpcode::LOOKUP), &c_name("hello.txt"))
        .unwrap();
    assert_eq!(e1.nodeid, e2.nodeid);
    assert_eq!(e1.attr.size, 5);

    let node_hdr = |op| FuseInHeader {
        nodeid: e1.nodeid,
        ..hdr(op)
    };

    // get_attr without FH succeeds.
    let attr = fuse
        .get_attr(&node_hdr(FuseOpcode::GETATTR), &FuseGetattrIn::default())
        .unwrap();
    assert_eq!(attr.attr.size, 5);

    // get_attr with FH before open fails with InvalidFileHandle (EBADF).
    let err = fuse
        .get_attr(
            &node_hdr(FuseOpcode::GETATTR),
            &FuseGetattrIn {
                getattr_flags: FuseGetattrFlag::FH.bits(),
                fh: 0,
                ..Default::default()
            },
        )
        .unwrap_err();
    assert_matches!(err, Error::InvalidFileHandle { .. });
    assert_eq!(err.error_code(), LinuxErrno::EBADF.raw());

    // Open file, check mismatched FH fails and matching FH succeeds.
    let opened = fuse
        .open(
            &node_hdr(FuseOpcode::OPEN),
            &FuseOpenIn {
                flags: libc::O_RDONLY as u32,
                open_flags: 0,
            },
        )
        .unwrap();
    assert_matches!(
        fuse.get_attr(
            &node_hdr(FuseOpcode::GETATTR),
            &FuseGetattrIn {
                getattr_flags: FuseGetattrFlag::FH.bits(),
                fh: opened.fh.wrapping_add(1),
                ..Default::default()
            },
        ),
        Err(Error::InvalidFileHandle { .. })
    );
    let attr = fuse
        .get_attr(
            &node_hdr(FuseOpcode::GETATTR),
            &FuseGetattrIn {
                getattr_flags: FuseGetattrFlag::FH.bits(),
                fh: opened.fh,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(attr.attr.size, 5);

    // Partial forget(1) keeps node alive; second forget(1) removes it (ENOENT).
    fuse.forget(&node_hdr(FuseOpcode::FORGET), &FuseForgetIn { nlookup: 1 })
        .unwrap();
    assert!(
        fuse.get_attr(&node_hdr(FuseOpcode::GETATTR), &FuseGetattrIn::default())
            .is_ok()
    );
    fuse.forget(&node_hdr(FuseOpcode::FORGET), &FuseForgetIn { nlookup: 1 })
        .unwrap();
    let err = fuse
        .get_attr(&node_hdr(FuseOpcode::GETATTR), &FuseGetattrIn::default())
        .unwrap_err();
    assert_matches!(err, Error::NodeId { .. });
    assert_eq!(err.error_code(), LinuxErrno::ENOENT.raw());

    // Symlink swap after lookup is blocked by O_NOFOLLOW (ELOOP).
    let target = dirs.outside.join("secret");
    fs::write(&target, "secret").unwrap();
    let entry = fuse
        .lookup(&hdr(FuseOpcode::LOOKUP), &c_name("hello.txt"))
        .unwrap();
    fs::remove_file(&file).unwrap();
    unix::fs::symlink(&target, &file).unwrap();
    let err = fuse
        .get_attr(
            &FuseInHeader {
                nodeid: entry.nodeid,
                ..hdr(FuseOpcode::GETATTR)
            },
            &FuseGetattrIn::default(),
        )
        .unwrap_err();
    assert_eq!(err.error_code(), LinuxErrno::ELOOP.raw());
}

#[test]
fn file_io_lifecycle_test() {
    let dirs = Dirs::new();
    let file_path = dirs.share.join("data.bin");
    File::create(&file_path).unwrap();
    let mut fuse = dirs.passthrough();

    let entry = fuse
        .lookup(&hdr(FuseOpcode::LOOKUP), &c_name("data.bin"))
        .unwrap();
    let node_hdr = |op| FuseInHeader {
        nodeid: entry.nodeid,
        ..hdr(op)
    };

    // Read/write before open returns FileNotOpened (EBADF).
    let mut rbuf = [0u8; 8];
    let err = fuse
        .read(
            &node_hdr(FuseOpcode::READ),
            &FuseReadIn::default(),
            &mut [IoSliceMut::new(&mut rbuf)],
        )
        .unwrap_err();
    assert_matches!(err, Error::FileNotOpened { .. });
    assert_eq!(err.error_code(), LinuxErrno::EBADF.raw());
    assert_matches!(
        fuse.write(
            &node_hdr(FuseOpcode::WRITE),
            &FuseWriteIn::default(),
            &[IoSlice::new(b"x")],
        ),
        Err(Error::FileNotOpened { .. })
    );

    // Invalid O_ACCMODE (3) fails with InvalidAccMode (EINVAL).
    let err = fuse
        .open(
            &node_hdr(FuseOpcode::OPEN),
            &FuseOpenIn {
                flags: 3,
                open_flags: 0,
            },
        )
        .unwrap_err();
    assert_matches!(err, Error::InvalidAccMode { mode: 3, .. });
    assert_eq!(err.error_code(), LinuxErrno::EINVAL.raw());

    // Open O_WRONLY, perform vectored write at offset 0 and offset 5, flush, syncfs, release.
    let w_open = fuse
        .open(
            &node_hdr(FuseOpcode::OPEN),
            &FuseOpenIn {
                flags: libc::O_WRONLY as u32,
                open_flags: 0,
            },
        )
        .unwrap();
    let w1 = fuse
        .write(
            &node_hdr(FuseOpcode::WRITE),
            &FuseWriteIn {
                fh: w_open.fh,
                offset: 0,
                size: 5,
                ..Default::default()
            },
            &[IoSlice::new(b"he"), IoSlice::new(b"llo")],
        )
        .unwrap();
    assert_eq!(w1.size, 5);
    let w2 = fuse
        .write(
            &node_hdr(FuseOpcode::WRITE),
            &FuseWriteIn {
                fh: w_open.fh,
                offset: 5,
                size: 6,
                ..Default::default()
            },
            &[IoSlice::new(b" "), IoSlice::new(b"world")],
        )
        .unwrap();
    assert_eq!(w2.size, 6);
    fuse.flush(&node_hdr(FuseOpcode::FLUSH), &FuseFlushIn::default())
        .unwrap();
    fuse.syncfs(&node_hdr(FuseOpcode::SYNCFS), &FuseSyncfsIn::default())
        .unwrap();
    fuse.release(&node_hdr(FuseOpcode::RELEASE), &FuseReleaseIn::default())
        .unwrap();

    // Open O_RDONLY and perform vectored read at non-zero offset.
    let r_open = fuse
        .open(
            &node_hdr(FuseOpcode::OPEN),
            &FuseOpenIn {
                flags: libc::O_RDONLY as u32,
                open_flags: 0,
            },
        )
        .unwrap();
    let mut p1 = [0u8; 3];
    let mut p2 = [0u8; 5];
    let n = fuse
        .read(
            &node_hdr(FuseOpcode::READ),
            &FuseReadIn {
                fh: r_open.fh,
                offset: 3,
                size: 8,
                ..Default::default()
            },
            &mut [IoSliceMut::new(&mut p1), IoSliceMut::new(&mut p2)],
        )
        .unwrap();
    assert_eq!(n, 8);
    assert_eq!(&p1, b"lo ");
    assert_eq!(&p2, b"world");

    fuse.release(&node_hdr(FuseOpcode::RELEASE), &FuseReleaseIn::default())
        .unwrap();
    assert_matches!(
        fuse.read(
            &node_hdr(FuseOpcode::READ),
            &FuseReadIn::default(),
            &mut [IoSliceMut::new(&mut p1)],
        ),
        Err(Error::FileNotOpened { .. })
    );
}

#[test]
fn unlink_rmdir_and_rename_test() {
    let dirs = Dirs::new();
    fs::create_dir(dirs.share.join("sub")).unwrap();
    fs::write(dirs.share.join("a.txt"), "payload").unwrap();
    let mut fuse = dirs.passthrough();

    let sub = fuse
        .lookup(&hdr(FuseOpcode::LOOKUP), &c_name("sub"))
        .unwrap();

    // Rename a.txt into sub/b.txt.
    let names = [c_name("a.txt"), c_name("b.txt")].concat();
    fuse.rename(
        &hdr(FuseOpcode::RENAME),
        &FuseRenameIn { newdir: sub.nodeid },
        &names,
    )
    .unwrap();
    assert!(!dirs.share.join("a.txt").exists());
    assert_eq!(
        fs::read_to_string(dirs.share.join("sub/b.txt")).unwrap(),
        "payload"
    );

    // rename2 with NOREPLACE returns Unsupported (EOPNOTSUPP).
    let err = fuse
        .rename2(
            &FuseInHeader {
                nodeid: sub.nodeid,
                ..hdr(FuseOpcode::RENAME2)
            },
            &FuseRename2In {
                newdir: sub.nodeid,
                flags: RenameFlag::NOREPLACE.bits(),
                padding: 0,
            },
            &[c_name("b.txt"), c_name("c.txt")].concat(),
        )
        .unwrap_err();
    assert_matches!(err, Error::Unsupported { .. });
    assert_eq!(err.error_code(), LinuxErrno::EOPNOTSUPP.raw());

    // Malformed rename2 buffers (empty / missing second name) fail with EINVAL.
    assert_eq!(
        fuse.rename2(&hdr(FuseOpcode::RENAME2), &FuseRename2In::default(), &[])
            .unwrap_err()
            .error_code(),
        LinuxErrno::EINVAL.raw()
    );
    assert_eq!(
        fuse.rename2(
            &hdr(FuseOpcode::RENAME2),
            &FuseRename2In::default(),
            &c_name("only_one"),
        )
        .unwrap_err()
        .error_code(),
        LinuxErrno::EINVAL.raw()
    );

    // Non-empty rmdir fails, unlink succeeds, then empty rmdir succeeds.
    assert!(fuse.rmdir(&hdr(FuseOpcode::RMDIR), &c_name("sub")).is_err());
    fuse.unlink(
        &FuseInHeader {
            nodeid: sub.nodeid,
            ..hdr(FuseOpcode::UNLINK)
        },
        &c_name("b.txt"),
    )
    .unwrap();
    fuse.rmdir(&hdr(FuseOpcode::RMDIR), &c_name("sub")).unwrap();
    assert!(!dirs.share.join("sub").exists());
}

#[test]
fn dax_mapping_lifecycle_test() {
    let page = unsafe { sysconf(_SC_PAGESIZE) as u64 };
    let dirs = Dirs::new();
    let file_path = dirs.share.join("dax.bin");
    let f = File::create(&file_path).unwrap();
    f.set_len(2 * page).unwrap();
    fs::write(&file_path, b"hello-dax").unwrap();
    File::options()
        .write(true)
        .open(&file_path)
        .unwrap()
        .set_len(2 * page)
        .unwrap();

    let mut fuse = dirs.passthrough();
    let entry = fuse
        .lookup(&hdr(FuseOpcode::LOOKUP), &c_name("dax.bin"))
        .unwrap();
    let node_hdr = |op| FuseInHeader {
        nodeid: entry.nodeid,
        ..hdr(op)
    };

    // Without DAX region attached, setup_mapping and remove_mapping return ENOSYS.
    assert_eq!(
        fuse.setup_mapping(
            &node_hdr(FuseOpcode::SETUPMAPPING),
            &FuseSetupmappingIn::default(),
        )
        .unwrap_err()
        .error_code(),
        LinuxErrno::ENOSYS.raw()
    );
    assert_eq!(
        fuse.remove_mapping(&node_hdr(FuseOpcode::REMOVEMAPPING), &[])
            .unwrap_err()
            .error_code(),
        LinuxErrno::ENOSYS.raw()
    );

    // Attach a real 2-page DAX window.
    let window = ArcMemPages::from_anonymous(2 * page as usize, Some(PROT_NONE), None).unwrap();
    fuse.set_dax_region(Box::new(window.clone()));

    // Unopened file returns FileNotOpened.
    assert_matches!(
        fuse.setup_mapping(
            &node_hdr(FuseOpcode::SETUPMAPPING),
            &FuseSetupmappingIn {
                foffset: 0,
                len: page,
                flags: FuseSetupmappingFlag::READ.bits(),
                moffset: 0,
                ..Default::default()
            },
        ),
        Err(Error::FileNotOpened { .. })
    );

    // Open file O_RDWR and map both pages with READ | WRITE.
    let opened = fuse
        .open(
            &node_hdr(FuseOpcode::OPEN),
            &FuseOpenIn {
                flags: libc::O_RDWR as u32,
                open_flags: 0,
            },
        )
        .unwrap();
    fuse.setup_mapping(
        &node_hdr(FuseOpcode::SETUPMAPPING),
        &FuseSetupmappingIn {
            fh: opened.fh,
            foffset: 0,
            len: 2 * page,
            flags: (FuseSetupmappingFlag::READ | FuseSetupmappingFlag::WRITE).bits(),
            moffset: 0,
        },
    )
    .unwrap();

    // Read existing bytes and write through the DAX mapping back to the file.
    let ptr = window.addr() as *mut u8;
    unsafe {
        assert_eq!(slice::from_raw_parts(ptr, 9), b"hello-dax");
        slice::from_raw_parts_mut(ptr, 9).copy_from_slice(b"world-dax");
    }
    let mut check = [0u8; 9];
    File::open(&file_path)
        .unwrap()
        .read_exact(&mut check)
        .unwrap();
    assert_eq!(&check, b"world-dax");

    // Out-of-bounds DAX offset fails with InvalidDaxRange (EINVAL).
    let err = fuse
        .setup_mapping(
            &node_hdr(FuseOpcode::SETUPMAPPING),
            &FuseSetupmappingIn {
                fh: opened.fh,
                foffset: 0,
                len: page,
                flags: FuseSetupmappingFlag::READ.bits(),
                moffset: 2 * page,
            },
        )
        .unwrap_err();
    assert_matches!(err, Error::InvalidDaxRange { .. });
    assert_eq!(err.error_code(), LinuxErrno::EINVAL.raw());

    // Truncated remove_mapping header or entry payload returns EINVAL.
    assert_eq!(
        fuse.remove_mapping(&node_hdr(FuseOpcode::REMOVEMAPPING), &[0u8; 2])
            .unwrap_err()
            .error_code(),
        LinuxErrno::EINVAL.raw()
    );
    let trunc_entry = FuseRemovemappingIn { count: 1 };
    assert_eq!(
        fuse.remove_mapping(&node_hdr(FuseOpcode::REMOVEMAPPING), trunc_entry.as_bytes(),)
            .unwrap_err()
            .error_code(),
        LinuxErrno::EINVAL.raw()
    );

    // Remove both pages in a single multi-entry REMOVEMAPPING request.
    let mut rm_buf = Vec::new();
    rm_buf.extend_from_slice(FuseRemovemappingIn { count: 2 }.as_bytes());
    rm_buf.extend_from_slice(
        FuseRemovemappingOne {
            moffset: 0,
            len: page,
        }
        .as_bytes(),
    );
    rm_buf.extend_from_slice(
        FuseRemovemappingOne {
            moffset: page,
            len: page,
        }
        .as_bytes(),
    );
    fuse.remove_mapping(&node_hdr(FuseOpcode::REMOVEMAPPING), &rm_buf)
        .unwrap();
}
