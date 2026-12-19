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
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use assert_matches::assert_matches;

use crate::vfio::{
    self, Error, PciConfigMaskSpec, PciConfigMirrorSpec, VfioCdevSpec, VfioContainerSpec,
    VfioGroupSpec, VfioIoasSpec, VfioLegacyDeviceSpec, VfioUserSpec,
};

#[test]
fn test_vfio_specs_deserialization() {
    // VfioCdevSpec
    let cdev_aco = "path=/dev/vfio/devices/vfio0,ioas=my_ioas";
    let cdev_spec: VfioCdevSpec = serde_aco::from_arg(cdev_aco).unwrap();
    assert_eq!(cdev_spec.path.to_str().unwrap(), "/dev/vfio/devices/vfio0");
    assert_eq!(cdev_spec.ioas.as_deref(), Some("my_ioas"));
    assert!(cdev_spec.pci.config_mirrors.is_empty());

    let objects = HashMap::from([
        (
            "id_pci_cdev",
            "config_mirrors=id_cms_cdev,hide_caps=id_hc,hide_ext_caps=id_hec,config_masks=id_masks,max_msix_vectors=32",
        ),
        (
            "id_pci_legacy",
            "config_mirrors=id_cms_legacy,hide_caps=0x05,hide_ext_caps=0x000b,config_masks=id_masks,max_msix_vectors=16",
        ),
        ("id_cms_cdev", "id_cm_88000"),
        ("id_cms_legacy", "id_cm_1800,id_cm_88000"),
        ("id_cm_88000", "bar=0,start=0x88000"),
        ("id_cm_1800", "bar=0,start=0x1800,size=0x100"),
        ("id_hc", "0x01,0x14"),
        ("id_hec", "0x000b,0x0010"),
        ("id_masks", "id_m1,id_m2"),
        ("id_m1", "start=0x100,size=0x40"),
        ("id_m2", "start=0x200,size=0x10,readonly=true"),
    ]);
    let cdev_mirror: VfioCdevSpec =
        serde_aco::from_args("path=/dev/vfio/devices/vfio0,pci=id_pci_cdev", &objects).unwrap();
    assert_eq!(
        cdev_mirror.pci.config_mirrors,
        [PciConfigMirrorSpec {
            bar: 0,
            start: 0x88000,
            size: 4096,
        }]
    );
    assert_eq!(cdev_mirror.pci.hide_caps, vec![0x01, 0x14]);
    assert_eq!(cdev_mirror.pci.hide_ext_caps, vec![0x000b, 0x0010]);
    assert_eq!(
        cdev_mirror.pci.config_masks,
        vec![
            PciConfigMaskSpec {
                start: 0x100,
                size: 0x40,
                readonly: false,
            },
            PciConfigMaskSpec {
                start: 0x200,
                size: 0x10,
                readonly: true,
            },
        ]
    );
    assert_eq!(cdev_mirror.pci.max_msix_vectors, Some(32));

    // VfioIoasSpec
    let ioas_aco = "name=ioas0,dev_iommu=/dev/iommu";
    let ioas_spec: VfioIoasSpec = serde_aco::from_arg(ioas_aco).unwrap();
    assert_eq!(&*ioas_spec.name, "ioas0");
    assert_eq!(ioas_spec.dev_iommu.unwrap().to_str().unwrap(), "/dev/iommu");

    // VfioGroupSpec
    let group_aco = "path=/dev/vfio/12,devices=0000:06:0d.0,container=c0";
    let group_spec: VfioGroupSpec = serde_aco::from_arg(group_aco).unwrap();
    assert_eq!(group_spec.path.to_str().unwrap(), "/dev/vfio/12");
    assert_eq!(group_spec.devices.len(), 1);
    assert_eq!(&*group_spec.devices[0], "0000:06:0d.0");
    assert_eq!(group_spec.container.as_deref(), Some("c0"));

    // VfioContainerSpec
    let container_aco = "name=c0,dev_vfio=/dev/vfio/vfio";
    let container_spec: VfioContainerSpec = serde_aco::from_arg(container_aco).unwrap();
    assert_eq!(&*container_spec.name, "c0");
    assert_eq!(
        container_spec.dev_vfio.unwrap().to_str().unwrap(),
        "/dev/vfio/vfio"
    );

    // VfioLegacyDeviceSpec (explicit group and auto-resolved group)
    let legacy_aco = "device=0000:06:0d.0,group=/dev/vfio/12,container=c0,pci=id_pci_legacy";
    let legacy_spec: VfioLegacyDeviceSpec = serde_aco::from_args(legacy_aco, &objects).unwrap();
    assert_eq!(&*legacy_spec.device, "0000:06:0d.0");
    assert_eq!(
        legacy_spec.group.as_deref(),
        Some(Path::new("/dev/vfio/12"))
    );
    assert_eq!(legacy_spec.container.as_deref(), Some("c0"));
    assert_eq!(
        legacy_spec.pci.config_mirrors,
        [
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
        ]
    );
    assert_eq!(legacy_spec.pci.hide_caps, vec![0x05]);
    assert_eq!(legacy_spec.pci.hide_ext_caps, vec![0x000b]);
    assert_eq!(legacy_spec.pci.config_masks.len(), 2);
    assert_eq!(legacy_spec.pci.max_msix_vectors, Some(16));

    let legacy_auto: VfioLegacyDeviceSpec = serde_aco::from_arg("device=0000:06:0e.0").unwrap();
    assert_eq!(&*legacy_auto.device, "0000:06:0e.0");
    assert!(legacy_auto.group.is_none());
    assert!(legacy_auto.container.is_none());
    assert!(legacy_auto.pci.config_mirrors.is_empty());
    assert!(legacy_auto.pci.hide_caps.is_empty());
    assert!(legacy_auto.pci.hide_ext_caps.is_empty());
    assert!(legacy_auto.pci.config_masks.is_empty());
    assert!(legacy_auto.pci.max_msix_vectors.is_none());

    // Help text exposes nested VfioPciSpec and PciConfigMirrorSpec sections.
    let cdev_help = serde_aco::help_text::<VfioCdevSpec>("vfio-cdev");
    assert!(cdev_help.contains("pci=<VfioPciSpec>"));
    assert!(cdev_help.contains("# VfioPciSpec"));
    assert!(cdev_help.contains("# PciConfigMirrorSpec"));
    let legacy_help = serde_aco::help_text::<VfioLegacyDeviceSpec>("vfio-legacy-device");
    assert!(legacy_help.contains("pci=<VfioPciSpec>"));
    assert!(legacy_help.contains("# VfioPciSpec"));
    assert!(legacy_help.contains("# PciConfigMirrorSpec"));

    // VfioUserSpec
    let user_aco = "socket=/tmp/vfio-user.sock";
    let user_spec: VfioUserSpec = serde_aco::from_arg(user_aco).unwrap();
    assert_eq!(user_spec.socket.to_str().unwrap(), "/tmp/vfio-user.sock");
}

#[test]
fn test_vfio_group_dev_id_resolves_symlinks_and_rejects_regular_files() {
    let tmp = tempfile::tempdir().unwrap();
    let link = tmp.path().join("group_link");
    symlink("/dev/null", &link).unwrap();

    let direct_id = vfio::vfio_group_dev_id(Path::new("/dev/null")).unwrap();
    let symlink_id = vfio::vfio_group_dev_id(&link).unwrap();
    assert_eq!(symlink_id, direct_id);

    let regular = tmp.path().join("not_a_chardev");
    fs::write(&regular, b"").unwrap();
    assert_matches!(
        vfio::vfio_group_dev_id(&regular),
        Err(Error::AccessDevice { .. })
    );
}

#[test]
fn test_resolve_vfio_group_path_in() {
    let tmp = tempfile::tempdir().unwrap();
    let sysfs_pci = tmp.path().join("pci");
    let dev_vfio = tmp.path().join("vfio");
    let groups_dir = tmp.path().join("iommu_groups");

    let dev0 = sysfs_pci.join("0000:06:0d.0");
    let grp12 = groups_dir.join("12");
    fs::create_dir_all(&dev0).unwrap();
    fs::create_dir_all(&grp12).unwrap();
    symlink(&grp12, dev0.join("iommu_group")).unwrap();
    assert_eq!(
        vfio::resolve_vfio_group_path_in(&sysfs_pci, &dev_vfio, "0000:06:0d.0").unwrap(),
        dev_vfio.join("12")
    );

    // Missing iommu_group symlink returns System error.
    assert_matches!(
        vfio::resolve_vfio_group_path_in(&sysfs_pci, &dev_vfio, "0000:ff:00.0"),
        Err(Error::System { .. })
    );
}
