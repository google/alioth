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

use std::marker::PhantomData;
use std::path::Path;
use std::sync::Arc;

use alioth::mem::mapped::RamBus;
use alioth::virtio::dev::blk::BlkFileSpec;
use assert_matches::assert_matches;
use clap::Parser;
use tempfile::NamedTempFile;

use crate::vu::{self, DevArgs, DevType, Error};
use crate::{Cli, Command};

#[test]
fn test_vu_cli_parse() {
    let cli = Cli::try_parse_from([
        "alioth",
        "vu",
        "-s",
        "/tmp/vu.sock",
        "blk",
        "-p",
        "path=id_disk,readonly=true",
        "-o",
        "id_disk,/tmp/my,disk.raw",
    ])
    .unwrap();
    let Command::Vu(vu_args) = cli.cmd else {
        panic!("expected vu subcommand");
    };
    assert_eq!(&*vu_args.socket, Path::new("/tmp/vu.sock"));
    let DevType::Blk(dev_args) = vu_args.ty else {
        panic!("expected blk device type");
    };
    assert_eq!(dev_args.param, "path=id_disk,readonly=true");
    assert_eq!(dev_args.objects, vec!["id_disk,/tmp/my,disk.raw"]);
}

#[test]
fn test_create_dev_blk() {
    let file = NamedTempFile::new().unwrap();
    file.as_file().set_len(4096).unwrap();

    let args = DevArgs::<BlkFileSpec> {
        param: "path=id_img,readonly=true".to_owned(),
        objects: vec![format!("id_img,{}", file.path().display())],
        phantom: PhantomData,
    };
    let memory = Arc::new(RamBus::new());
    let dev = vu::create_dev("blk-0".to_owned(), &args, memory).unwrap();
    assert_eq!(&*dev.name, "blk-0");
}

#[test]
fn test_create_dev_errors() {
    let memory = Arc::new(RamBus::new());

    let bad_obj = DevArgs::<BlkFileSpec> {
        param: "path=disk.raw".to_owned(),
        objects: vec!["bad_key,val".to_owned()],
        phantom: PhantomData,
    };
    assert_matches!(
        vu::create_dev("blk-0".to_owned(), &bad_obj, memory.clone()),
        Err(Error::ParseObjects { .. })
    );

    let bad_param = DevArgs::<BlkFileSpec> {
        param: "unknown_field=1".to_owned(),
        objects: vec![],
        phantom: PhantomData,
    };
    assert_matches!(
        vu::create_dev("blk-0".to_owned(), &bad_param, memory.clone()),
        Err(Error::ParseArg { .. })
    );

    let missing_file = DevArgs::<BlkFileSpec> {
        param: "path=/nonexistent/alioth-test-missing.raw".to_owned(),
        objects: vec![],
        phantom: PhantomData,
    };
    assert_matches!(
        vu::create_dev("blk-0".to_owned(), &missing_file, memory),
        Err(Error::CreateVirtio { .. })
    );
}
