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

use std::collections::HashMap;
use std::path::Path;

#[cfg(target_arch = "x86_64")]
use alioth::arch::sev::{SevPolicy, SnpPolicy};
#[cfg(target_arch = "x86_64")]
use alioth::arch::tdx::TdAttr;
use alioth::blk::ImageFormat;
use alioth::board::{BoardSpec, CpuSpec, CpuTopology, PlatformSpec};
use alioth::device::console::{ConsoleSpec, LogConsoleSpec};
use alioth::device::fw_cfg::{FwCfgContentSpec, FwCfgItemSpec};
use alioth::device::net::MacAddr;
#[cfg(target_arch = "x86_64")]
use alioth::hv::CocoSpec;
use alioth::loader::{Executable, PayloadSpec};
use alioth::mem::{MemBackend, MemSpec};
#[cfg(target_os = "linux")]
use alioth::vfio::{
    PciConfigMaskSpec, PciConfigMirrorSpec, VfioCdevSpec, VfioContainerSpec, VfioGroupSpec,
    VfioIoasSpec, VfioLegacyDeviceSpec, VfioPciSpec, VfioUserSpec,
};
use alioth::virtio::dev::balloon::BalloonSpec;
use alioth::virtio::dev::blk::BlkFileSpec;
use alioth::virtio::dev::entropy::EntropySpec;
use alioth::virtio::dev::fs::shared_dir::SharedDirSpec;
#[cfg(target_os = "linux")]
use alioth::virtio::dev::fs::vu::VuFsSpec;
#[cfg(target_os = "linux")]
use alioth::virtio::dev::net::tap::TapNetSpec;
#[cfg(target_os = "macos")]
use alioth::virtio::dev::net::vmnet::VmnetSpec;
use alioth::virtio::dev::vsock::UdsVsockSpec;
use alioth::virtio::worker::WorkerApi;
use assert_matches::assert_matches;
use clap::{CommandFactory, Parser};
use pretty_assertions::assert_eq;
use rstest::rstest;

use crate::boot::{BootArgs, Error, parse_args, parse_cpu_arg, parse_mem_arg, parse_payload_arg};
use crate::{Cli, Command};

use super::{BlkSpec, FsSpec, NetSpec, VmSpec, VsockSpec};

#[test]
fn test_parse_args() {
    let args = BootArgs {
        firmware: Some(Path::new("stage0.bin").into()),
        kernel: Some(Path::new("vmlinuz").into()),
        cmdline: Some("console=ttyS0".into()),
        initramfs: Some(Path::new("initramfs.cpio").into()),
        cpu: Some("count=16,topology=id_topo".into()),
        memory: Some("size=128G,backend=anon,shared=true".into()),
        pvpanic: true,
        #[cfg(target_arch = "aarch64")]
        platform: Some("acpi=true".into()),
        fw_cfg: vec![
            "name=item1,file=file1".into(),
            "name=item2,string=string2".into(),
        ],
        entropy: true,
        net: vec![
            #[cfg(target_os = "linux")]
            "tap,tap=/dev/tap86,mac=02:32:10:d0:00:01,mtu=1500".into(),
            #[cfg(target_os = "linux")]
            "tap,if=tap1,mac=ea:c2:14:80:10:01,mtu=1500,queue_pairs=2,api=mio".into(),
            #[cfg(target_os = "macos")]
            "vmnet,mac=a0:d0:ea:8a:d3:37".into(),
        ],
        blk: vec![
            "file,path=ubuntu-25.04-server-cloudimg.raw".into(),
            "file,path=cloudinit.img,readonly=true".into(),
        ],
        coco: None,
        fs: vec![
            "dir,tag=home,path=/home,dax_window=1g".into(),
            #[cfg(target_os = "linux")]
            "vu,socket=fs.vsock,tag=vufs".into(),
        ],
        vsock: Some("uds,cid=3,path=vsock_3.sock".into()),
        balloon: Some("free_page_reporting=true".into()),
        #[cfg(target_os = "linux")]
        vfio_cdev: vec!["path=/dev/vfio/devices/vfio0,ioas=default,pci=id_pci_cdev".into()],
        #[cfg(target_os = "linux")]
        vfio_ioas: vec!["name=default,dev_iommu=/dev/iommu".into()],
        #[cfg(target_os = "linux")]
        vfio_legacy_device: vec![
            "device=0000:06:0d.0,group=/dev/vfio/26,container=gpu_container,pci=id_pci_legacy"
                .into(),
            "device=0000:06:0e.0".into(),
        ],
        #[cfg(target_os = "linux")]
        vfio_group: vec!["path=/dev/vfio/26,container=gpu_container,devices=id_gpus".into()],
        #[cfg(target_os = "linux")]
        vfio_container: vec!["name=gpu_container,dev_vfio=/dev/vfio/vfio".into()],
        #[cfg(target_os = "linux")]
        vfio_user: vec!["socket=/tmp/nvme.sock".into()],
        ..Default::default()
    };
    let objects = HashMap::from([
        ("id_topo", "smt=true,sockets=1,cores=8"),
        #[cfg(target_os = "linux")]
        ("id_gpus", "0000:06:0d.0,0000:06:0d.1"),
        #[cfg(target_os = "linux")]
        (
            "id_pci_cdev",
            "config_mirrors=id_cms_cdev,hide_caps=0x01,hide_ext_caps=0x000b,config_masks=id_masks,max_msix_vectors=32",
        ),
        #[cfg(target_os = "linux")]
        ("id_pci_legacy", "config_mirrors=id_cms_legacy"),
        #[cfg(target_os = "linux")]
        ("id_cms_cdev", "id_cm_88000"),
        #[cfg(target_os = "linux")]
        ("id_cms_legacy", "id_cm_1800,id_cm_88000"),
        #[cfg(target_os = "linux")]
        ("id_cm_88000", "bar=0,start=0x88000"),
        #[cfg(target_os = "linux")]
        ("id_cm_1800", "bar=0,start=0x1800,size=0x100"),
        #[cfg(target_os = "linux")]
        ("id_masks", "id_mask0"),
        #[cfg(target_os = "linux")]
        ("id_mask0", "start=0x200,size=0x10,readonly=true"),
    ]);
    let spec = parse_args(args, objects).unwrap();
    let want = VmSpec {
        console: Default::default(),
        board: BoardSpec {
            cpu: CpuSpec {
                count: 16,
                topology: CpuTopology {
                    smt: true,
                    cores: 8,
                    sockets: 1,
                    thread_contiguous: false,
                },
            },
            mem: MemSpec {
                size: 128 << 30,
                backend: MemBackend::Anonymous,
                shared: true,
                #[cfg(target_os = "linux")]
                transparent_hugepage: false,
            },
            coco: None,
            platform: PlatformSpec {
                #[cfg(target_arch = "aarch64")]
                acpi: true,
            },
        },
        payload: PayloadSpec {
            executable: Some(Executable::Linux(Path::new("vmlinuz").into())),
            initramfs: Some(Path::new("initramfs.cpio").into()),
            cmdline: Some("console=ttyS0".into()),
            firmware: Some(Path::new("stage0.bin").into()),
        },
        net: vec![
            #[cfg(target_os = "linux")]
            NetSpec::Tap(TapNetSpec {
                mac: MacAddr([0x02, 0x32, 0x10, 0xd0, 0x00, 0x01]),
                mtu: 1500,
                tap: Some(Path::new("/dev/tap86").into()),
                ..Default::default()
            }),
            #[cfg(target_os = "linux")]
            NetSpec::Tap(TapNetSpec {
                mac: MacAddr([0xea, 0xc2, 0x14, 0x80, 0x10, 0x01]),
                mtu: 1500,
                if_name: Some("tap1".into()),
                queue_pairs: 2,
                api: WorkerApi::Mio,
                ..Default::default()
            }),
            #[cfg(target_os = "macos")]
            NetSpec::Vmnet(VmnetSpec {
                mac: Some(MacAddr([0xa0, 0xd0, 0xea, 0x8a, 0xd3, 0x37])),
            }),
        ],
        blk: vec![
            BlkSpec::File(BlkFileSpec {
                path: Path::new("ubuntu-25.04-server-cloudimg.raw").into(),
                format: ImageFormat::Raw,
                readonly: false,
                backing_files: false,
                api: WorkerApi::Mio,
            }),
            BlkSpec::File(BlkFileSpec {
                path: Path::new("cloudinit.img").into(),
                format: ImageFormat::Raw,
                readonly: true,
                backing_files: false,
                api: WorkerApi::Mio,
            }),
        ],
        fs: vec![
            FsSpec::Dir(SharedDirSpec {
                path: Path::new("/home").into(),
                tag: "home".into(),
                dax_window: 1 << 30,
            }),
            #[cfg(target_os = "linux")]
            FsSpec::Vu(VuFsSpec {
                socket: Path::new("fs.vsock").into(),
                tag: Some("vufs".into()),
                dax_window: 0,
            }),
        ],
        vsock: Some(VsockSpec::Uds(UdsVsockSpec {
            cid: 3,
            path: Path::new("vsock_3.sock").into(),
        })),
        entropy: Some(EntropySpec::default()),
        balloon: Some(BalloonSpec {
            free_page_reporting: true,
        }),
        pvpanic: true,
        fw_cfg: vec![
            FwCfgItemSpec {
                name: "item1".into(),
                content: FwCfgContentSpec::File(Path::new("file1").into()),
            },
            FwCfgItemSpec {
                name: "item2".into(),
                content: FwCfgContentSpec::String("string2".into()),
            },
        ],
        #[cfg(target_os = "linux")]
        vfio_cdev: vec![VfioCdevSpec {
            path: Path::new("/dev/vfio/devices/vfio0").into(),
            ioas: Some("default".into()),
            pci: VfioPciSpec {
                config_mirrors: vec![PciConfigMirrorSpec {
                    bar: 0,
                    start: 0x88000,
                    size: 4096,
                }],
                hide_caps: vec![0x01],
                hide_ext_caps: vec![0x000b],
                config_masks: vec![PciConfigMaskSpec {
                    start: 0x200,
                    size: 0x10,
                    readonly: true,
                }],
                max_msix_vectors: Some(32),
            },
        }],
        #[cfg(target_os = "linux")]
        vfio_ioas: vec![VfioIoasSpec {
            name: "default".into(),
            dev_iommu: Some(Path::new("/dev/iommu").into()),
        }],
        #[cfg(target_os = "linux")]
        vfio_container: vec![VfioContainerSpec {
            name: "gpu_container".into(),
            dev_vfio: Some(Path::new("/dev/vfio/vfio").into()),
        }],
        #[cfg(target_os = "linux")]
        vfio_legacy_device: vec![
            VfioLegacyDeviceSpec {
                device: "0000:06:0d.0".into(),
                group: Some(Path::new("/dev/vfio/26").into()),
                container: Some("gpu_container".into()),
                pci: VfioPciSpec {
                    config_mirrors: vec![
                        PciConfigMirrorSpec {
                            bar: 0,
                            start: 0x1800,
                            size: 0x100,
                        },
                        PciConfigMirrorSpec {
                            bar: 0,
                            start: 0x88000,
                            size: 4096,
                        },
                    ],
                    ..Default::default()
                },
            },
            VfioLegacyDeviceSpec {
                device: "0000:06:0e.0".into(),
                group: None,
                container: None,
                pci: VfioPciSpec::default(),
            },
        ],
        #[cfg(target_os = "linux")]
        vfio_group: vec![VfioGroupSpec {
            path: Path::new("/dev/vfio/26").into(),
            container: Some("gpu_container".into()),
            devices: vec!["0000:06:0d.0".into(), "0000:06:0d.1".into()],
        }],
        #[cfg(target_os = "linux")]
        vfio_user: vec![VfioUserSpec {
            socket: Path::new("/tmp/nvme.sock").into(),
        }],
    };
    assert_eq!(spec, want);
}

#[rstest]
#[cfg_attr(target_os = "macos", case(
    "vmnet",
    NetSpec::Vmnet(VmnetSpec { mac: None })
))]
#[cfg_attr(target_os = "linux", case(
    "tap,tap=/dev/tap86,mac=02:32:10:d0:00:01,mtu=1500,api=iouring",
    NetSpec::Tap(TapNetSpec {
        mac: MacAddr([0x02, 0x32, 0x10, 0xd0, 0x00, 0x01]),
        mtu: 1500,
        tap: Some(Path::new("/dev/tap86").into()),
        api: WorkerApi::IoUring,
        ..Default::default()
    }),
))]
#[cfg_attr(target_os = "linux", case(
    "tap,if=tap0,mac=02:32:10:d0:00:02",
    NetSpec::Tap(TapNetSpec {
        mac: MacAddr([0x02, 0x32, 0x10, 0xd0, 0x00, 0x02]),
        mtu: 0,
        if_name: Some("tap0".into()),
        ..Default::default()
    }),
))]
fn test_parse_net_arg(#[case] arg: &str, #[case] want: NetSpec) {
    let objects = HashMap::new();
    assert_eq!(
        serde_aco::from_args::<NetSpec>(arg, &objects).unwrap(),
        want
    );
}

#[cfg(target_os = "linux")]
#[rstest]
#[case("tap,tap=/dev/tap86,mut=1500", "Ignored(\"mut\")")]
#[case("tap,if=tap0,api=id_api", "IdNotFound(\"id_api\")")]
#[case("vu,sock=net.sock", "Ignored(\"sock\")")]
#[case("if=tap0,mac=02:32:10:d0:00:02", "unknown variant `if=tap0`")]
fn test_parse_net_arg_error(#[case] arg: &str, #[case] want: &str) {
    let err = serde_aco::from_args::<NetSpec>(arg, &HashMap::new()).unwrap_err();
    assert!(err.to_string().contains(want), "{err}");
}

#[rstest]
#[case(
    Some("count=16,topology=id_topo".into()),
    HashMap::from([("id_topo", "cores=8,sockets=2,smt=false")]),
    CpuSpec {
        count: 16,
        topology: CpuTopology { smt: false, cores: 8, sockets: 2, thread_contiguous: false },
    }
)]
#[case(
    None,
    HashMap::new(),
    CpuSpec {
        count: 1,
        topology: CpuTopology { smt: false, cores: 1, sockets: 1, thread_contiguous: false }
    }
)]
fn test_parse_cpu_arg(
    #[case] arg: Option<Box<str>>,
    #[case] objects: HashMap<&str, &str>,
    #[case] want: CpuSpec,
) {
    assert_eq!(parse_cpu_arg(arg, &objects).unwrap(), want,);
}

#[rstest]
#[case(
    None,
    MemSpec {
        size: 1 << 30,
        ..Default::default()
    }
)]
#[cfg_attr(target_os = "linux", case(
    Some("size=32g,backend=memfd,shared=true,thp=true".into()),
    MemSpec {
        size: 32 << 30,
        backend: MemBackend::Memfd,
        shared: true,
        transparent_hugepage: true
    }
))]
fn test_parse_mem_arg(#[case] arg: Option<String>, #[case] want: MemSpec) {
    let objects = HashMap::new();
    let spec = parse_mem_arg(arg, &objects).unwrap();
    assert_eq!(spec, want);
}

#[rstest]
#[case(
    BootArgs {
        kernel: Some(Path::new("vmlinuz").into()),
        cmdline: Some("console=ttyS0".into()),
        initramfs: Some(Path::new("initramfs.cpio").into()),
        ..Default::default()
    },
    PayloadSpec {
        firmware: None,
        initramfs: Some(Path::new("initramfs.cpio").into()),
        executable: Some(Executable::Linux(Path::new("vmlinuz").into())),
        cmdline: Some("console=ttyS0".into()),
    }
)]
#[cfg_attr(target_arch = "x86_64", case(
    BootArgs {
        pvh: Some(Path::new("vmlinux.bin").into()),
        cmdline: Some("console=ttyS0".into()),
        initramfs: Some(Path::new("initramfs.cpio").into()),
        ..Default::default()
    },
    PayloadSpec {
        firmware: None,
        initramfs: Some(Path::new("initramfs.cpio").into()),
        executable: Some(Executable::Pvh(Path::new("vmlinux.bin").into())),
        cmdline: Some("console=ttyS0".into()),
    }
))]
fn test_parse_payload_arg(#[case] mut args: BootArgs, #[case] want: PayloadSpec) {
    assert_eq!(parse_payload_arg(&mut args), want);
}

#[rstest]
#[case(
    "file,path=ubuntu-25.04-server-cloudimg.raw",
    BlkSpec::File(BlkFileSpec {
        path: Path::new("ubuntu-25.04-server-cloudimg.raw").into(),
        format: ImageFormat::Raw,
        readonly: false,
        backing_files: false,
        api: WorkerApi::Mio
    })
)]
#[case(
    "file,path=ubuntu-25.04-server-cloudimg.qcow2,format=qcow2",
    BlkSpec::File(BlkFileSpec {
        path: Path::new("ubuntu-25.04-server-cloudimg.qcow2").into(),
        format: ImageFormat::Qcow2,
        readonly: false,
        backing_files: false,
        api: WorkerApi::Mio
    })
)]
#[case(
    "file,path=overlay.qcow2,format=qcow2,backing_files=true",
    BlkSpec::File(BlkFileSpec {
        path: Path::new("overlay.qcow2").into(),
        format: ImageFormat::Qcow2,
        readonly: false,
        backing_files: true,
        api: WorkerApi::Mio
    })
)]
#[case(
    "file,path=cloudinit.img,readonly=true",
    BlkSpec::File(BlkFileSpec {
        path: Path::new("cloudinit.img").into(),
        format: ImageFormat::Raw,
        readonly: true,
        backing_files: false,
        api: WorkerApi::Mio
    })
)]
#[cfg_attr(target_os = "linux", case(
    "file,path=ubuntu-25.04-server-cloudimg.raw,api=io_uring",
    BlkSpec::File(BlkFileSpec {
        path: Path::new("ubuntu-25.04-server-cloudimg.raw").into(),
        format: ImageFormat::Raw,
        readonly: false,
        backing_files: false,
        api: WorkerApi::IoUring
    })
))]
#[cfg_attr(target_os = "linux", case(
    "file,path=disk.qcow2,format=qcow2,readonly=true,api=io_uring",
    BlkSpec::File(BlkFileSpec {
        path: Path::new("disk.qcow2").into(),
        format: ImageFormat::Qcow2,
        readonly: true,
        backing_files: false,
        api: WorkerApi::IoUring
    })
))]
fn test_parse_blk_arg(#[case] arg: &str, #[case] want: BlkSpec) {
    let objects = HashMap::new();
    assert_eq!(
        serde_aco::from_args::<BlkSpec>(arg, &objects).unwrap(),
        want
    );
}

#[rstest]
#[case("file,path=disk.img,readonyl=true", "Ignored(\"readonyl\")")]
#[case("file,path=disk.img,api=id_api", "IdNotFound(\"id_api\")")]
#[case("file,readonly=true", "Message(\"missing field `path`\")")]
#[case("disk.img", "unknown variant `disk.img`")]
#[case("path=disk.img,readonly=true", "unknown variant `path=disk.img`")]
#[cfg_attr(target_os = "linux", case("vu,sock=blk.sock", "Ignored(\"sock\")"))]
fn test_parse_blk_arg_error(#[case] arg: &str, #[case] want: &str) {
    let err = serde_aco::from_args::<BlkSpec>(arg, &HashMap::new()).unwrap_err();
    assert!(err.to_string().contains(want), "{err}");

    let args = BootArgs {
        blk: vec![arg.into()],
        ..Default::default()
    };
    assert_matches!(
        parse_args(args, HashMap::new()),
        Err(Error::ParseArg { arg: failed, .. }) if failed == arg
    );
}

#[test]
fn test_parse_args_defaults_and_console() {
    let args = BootArgs {
        cpu: Some("count=2".into()),
        console: Some("log,path=/tmp/vm.log,append=true".into()),
        #[cfg(target_arch = "x86_64")]
        coco: Some("sev,policy=0x1".into()),
        ..Default::default()
    };
    let spec = parse_args(args, HashMap::new()).unwrap();
    assert_eq!(
        spec.console,
        ConsoleSpec::Log(LogConsoleSpec {
            path: Path::new("/tmp/vm.log").into(),
            append: true,
        })
    );
    assert!(spec.entropy.is_none());
    assert!(spec.vsock.is_none());
    assert!(spec.balloon.is_none());
    assert_eq!(spec.board.cpu.count, 2);
    assert_eq!(spec.board.cpu.topology.cores, 2);
    assert_eq!(spec.board.cpu.topology.sockets, 1);
    #[cfg(target_arch = "x86_64")]
    assert_eq!(
        spec.board.coco,
        Some(CocoSpec::AmdSev {
            policy: SevPolicy::from_bits(0x1),
        })
    );
}

#[cfg(target_arch = "x86_64")]
#[rstest]
#[case("snp,policy=0x30000", CocoSpec::AmdSnp { policy: SnpPolicy::from_bits(0x30000) })]
#[case("tdx,attr=0", CocoSpec::IntelTdx { attr: TdAttr::from_bits_retain(0) })]
fn test_parse_args_coco(#[case] coco_arg: &str, #[case] want: CocoSpec) {
    let args = BootArgs {
        coco: Some(coco_arg.into()),
        ..Default::default()
    };
    let spec = parse_args(args, HashMap::new()).unwrap();
    assert_eq!(spec.board.coco, Some(want));
}

#[test]
fn test_parse_cpu_arg_auto_topology_and_error() {
    let objects = HashMap::from([("id_topo", "smt=true,sockets=2")]);
    let spec = parse_cpu_arg(Some("count=8,topology=id_topo".into()), &objects).unwrap();
    assert_eq!(
        spec,
        CpuSpec {
            count: 8,
            topology: CpuTopology {
                smt: true,
                cores: 2,
                sockets: 2,
                thread_contiguous: false,
            },
        }
    );

    assert_matches!(
        parse_cpu_arg(Some("invalid=1".into()), &HashMap::new()),
        Err(Error::ParseArg { .. })
    );
}

#[test]
fn test_cli_command_contract() {
    Cli::command().debug_assert();

    let cli = Cli::try_parse_from([
        "alioth",
        "run",
        "--kernel",
        "vmlinuz",
        "--cmd-line",
        "console=ttyS0",
    ])
    .unwrap();
    assert_matches!(cli.cmd, Command::Boot(args) if args.cmdline.as_deref() == Some("console=ttyS0"));
}
