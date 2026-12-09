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
use std::ffi::CStr;

use rstest::rstest;
use zerocopy::FromBytes;

use crate::firmware::dt::dtb::{
    FDT_BEGIN_NODE, FDT_END, FDT_END_NODE, FDT_HEADER_LAST_COMP_VERSION, FDT_HEADER_MAGIC,
    FDT_HEADER_VERSION, FDT_PROP, FdtHeader, FdtProp, FdtReserveEntry, StringBlock,
};
use crate::firmware::dt::{DeviceTree, Node, PropVal};

#[test]
fn test_string_block() {
    let mut block = StringBlock::new();
    assert_eq!(block.add("name1"), 0);
    assert_eq!(block.add("name2"), 6);
    assert_eq!(block.add("name1"), 0);
    assert_eq!(block.add("name3"), 12);
    let mut blob = vec![];
    block.write_as_blob(&mut blob);
    assert_eq!(blob, b"name1\0name2\0name3\0\0\0");
}

#[rstest]
#[case(PropVal::Empty, &[])]
#[case(PropVal::PHandle(1), &[0, 0, 0, 1])]
#[case(PropVal::U32(0xabcd_1234), &[0xab, 0xcd, 0x12, 0x34])]
#[case(PropVal::U64(0x4321_8765_09ab_fedc), &[0x43, 0x21, 0x87, 0x65, 0x09, 0xab, 0xfe, 0xdc])]
#[case(PropVal::Str("quantum"), b"quantum\0")]
#[case(PropVal::String("hello world!".to_owned()), b"hello world!\0\0\0\0")]
#[case(PropVal::StringList(vec!["hello".to_owned(), "world".to_owned()]), b"hello\0world\0")]
#[case(PropVal::U32List(vec![1,2,3]), &[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3])]
#[case(PropVal::U64List(vec![1,2]), &[0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2])]
#[case(PropVal::Bytes(c"hello world!".to_bytes_with_nul().to_owned()), b"hello world!\0\0\0\0")]
fn test_prop_val_write_as_blob(#[case] prop: PropVal, #[case] expected: &[u8]) {
    let mut blob = vec![];
    prop.write_as_blob(&mut blob);
    assert_eq!(blob, expected);
    assert_eq!(blob.len() & 0b11, 0);
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedNode {
    name: String,
    props: HashMap<String, Vec<u8>>,
    children: Vec<ParsedNode>,
}

fn read_cstr(slice: &[u8]) -> &str {
    CStr::from_bytes_until_nul(slice).unwrap().to_str().unwrap()
}

fn parse_struct_node(struct_blk: &[u8], strings_blk: &[u8], cursor: &mut usize) -> ParsedNode {
    assert_eq!(&struct_blk[*cursor..*cursor + 4], &FDT_BEGIN_NODE);
    *cursor += 4;
    let name = read_cstr(&struct_blk[*cursor..]).to_owned();
    *cursor = (*cursor + name.len() + 1).next_multiple_of(4);

    let mut props = HashMap::new();
    let mut children = Vec::new();
    loop {
        let token: [u8; 4] = struct_blk[*cursor..*cursor + 4].try_into().unwrap();
        match token {
            FDT_PROP => {
                *cursor += 4;
                let (prop, _) = FdtProp::read_from_prefix(&struct_blk[*cursor..]).unwrap();
                *cursor += size_of::<FdtProp>();
                let len = prop.len.to_ne() as usize;
                let name_off = prop.name_off.to_ne() as usize;
                let prop_name = read_cstr(&strings_blk[name_off..]).to_owned();
                let val = struct_blk[*cursor..*cursor + len].to_vec();
                *cursor = (*cursor + len).next_multiple_of(4);
                assert!(props.insert(prop_name, val).is_none());
            }
            FDT_BEGIN_NODE => {
                children.push(parse_struct_node(struct_blk, strings_blk, cursor));
            }
            FDT_END_NODE => {
                *cursor += 4;
                break;
            }
            other => panic!("unexpected FDT token {other:x?}"),
        }
    }
    ParsedNode {
        name,
        props,
        children,
    }
}

fn parse_fdt_blob(blob: &[u8]) -> (FdtHeader, Vec<(u64, u64)>, ParsedNode, Vec<&str>) {
    let (hdr, _) = FdtHeader::read_from_prefix(blob).unwrap();
    assert_eq!(hdr.magic.to_ne(), u32::from_be_bytes(FDT_HEADER_MAGIC));
    assert_eq!(hdr.version.to_ne(), FDT_HEADER_VERSION);
    assert_eq!(hdr.last_comp_version.to_ne(), FDT_HEADER_LAST_COMP_VERSION);
    assert_eq!(hdr.total_size.to_ne() as usize, blob.len());

    // Parse memory reservation block until (0, 0) terminator.
    let mut resv_off = hdr.off_mem_resvmap.to_ne() as usize;
    assert_eq!(resv_off % 8, 0);
    let mut reserved = Vec::new();
    loop {
        let (entry, _) = FdtReserveEntry::read_from_prefix(&blob[resv_off..]).unwrap();
        resv_off += size_of::<FdtReserveEntry>();
        let addr = entry.address.to_ne();
        let size = entry.size.to_ne();
        if addr == 0 && size == 0 {
            break;
        }
        reserved.push((addr, size));
    }

    let struct_off = hdr.off_dt_struct.to_ne() as usize;
    let struct_sz = hdr.size_dt_struct.to_ne() as usize;
    let strings_off = hdr.off_dt_strings.to_ne() as usize;
    let strings_sz = hdr.size_dt_strings.to_ne() as usize;
    assert_eq!(struct_off % 4, 0);
    let struct_blk = &blob[struct_off..struct_off + struct_sz];
    let strings_blk = &blob[strings_off..strings_off + strings_sz];

    let mut cursor = 0;
    let root = parse_struct_node(struct_blk, strings_blk, &mut cursor);
    assert_eq!(&struct_blk[cursor..cursor + 4], &FDT_END);
    assert_eq!(cursor + 4, struct_sz);

    // Collect non-empty NUL-terminated entries in strings block to verify deduplication.
    let mut strings = Vec::new();
    let mut s_cur = 0;
    while s_cur < strings_blk.len() && strings_blk[s_cur] != 0 {
        let s = read_cstr(&strings_blk[s_cur..]);
        strings.push(s);
        s_cur += s.len() + 1;
    }
    (hdr, reserved, root, strings)
}

#[test]
fn test_device_tree_empty_to_blob() {
    let dt = DeviceTree::new();
    let blob = dt.to_blob();
    let (hdr, reserved, root, strings) = parse_fdt_blob(&blob);
    assert_eq!(hdr.boot_cpuid_phys.to_ne(), 0);
    assert!(reserved.is_empty());
    assert_eq!(
        root,
        ParsedNode {
            name: String::new(),
            props: HashMap::new(),
            children: vec![],
        }
    );
    assert!(strings.is_empty());
}

#[test]
fn test_device_tree_full_to_blob() {
    let mut dt = DeviceTree::new();
    dt.boot_cpuid_phys = 1;
    dt.reserved_mem = vec![(0x4000_0000, 0x1000), (0x8000_0000, 0x20_0000)];
    dt.root
        .props
        .insert("compatible", PropVal::Str("linux,dummy-virt"));
    dt.root.props.insert("#address-cells", PropVal::U32(2));
    dt.root.props.insert("empty-flag", PropVal::Empty);

    // Nested nodes with lengths 3, 4, 5 to exercise 4-byte name alignment padding,
    // and repeated property names ("compatible", "reg") to verify string deduplication.
    let mut cpu0 = Node::default();
    cpu0.props.insert("compatible", PropVal::Str("arm,armv8"));
    cpu0.props.insert("reg", PropVal::U32(0));
    cpu0.props.insert("phandle", PropVal::PHandle(0x10));

    let mut cpus = Node::default();
    cpus.props.insert("#address-cells", PropVal::U32(1));
    cpus.nodes.push(("cpu@0".to_owned(), cpu0));

    let mut mem = Node::default();
    mem.props
        .insert("device_type", PropVal::String("memory".to_owned()));
    mem.props
        .insert("reg", PropVal::U64List(vec![0x4000_0000, 0x1000_0000]));

    let mut chosen = Node::default();
    chosen.props.insert(
        "bootargs",
        PropVal::StringList(vec!["console=ttyAMA0".to_owned(), "earlycon".to_owned()]),
    );
    chosen
        .props
        .insert("kaslr-seed", PropVal::U64(0x1122_3344_5566_7788));
    chosen.props.insert("raw", PropVal::Bytes(vec![1, 2, 3]));

    dt.root.nodes.push(("cpu".to_owned(), cpus));
    dt.root.nodes.push(("mem0".to_owned(), mem));
    dt.root.nodes.push(("chosen".to_owned(), chosen));

    let blob = dt.to_blob();
    let (hdr, reserved, root, strings) = parse_fdt_blob(&blob);
    assert_eq!(hdr.boot_cpuid_phys.to_ne(), 1);
    assert_eq!(
        reserved,
        vec![(0x4000_0000, 0x1000), (0x8000_0000, 0x20_0000)]
    );
    assert_eq!(root.name, "");
    assert_eq!(root.props["compatible"], b"linux,dummy-virt\0");
    assert_eq!(root.props["#address-cells"], 2u32.to_be_bytes());
    assert_eq!(root.props["empty-flag"], b"");

    assert_eq!(root.children.len(), 3);
    assert_eq!(root.children[0].name, "cpu");
    assert_eq!(root.children[0].children[0].name, "cpu@0");
    assert_eq!(
        root.children[0].children[0].props["phandle"],
        0x10u32.to_be_bytes()
    );

    assert_eq!(root.children[1].name, "mem0");
    assert_eq!(root.children[1].props["device_type"], b"memory\0");
    let expected_reg: Vec<u8> = [0x4000_0000u64, 0x1000_0000]
        .iter()
        .flat_map(|v| v.to_be_bytes())
        .collect();
    assert_eq!(root.children[1].props["reg"], expected_reg);

    assert_eq!(root.children[2].name, "chosen");
    assert_eq!(
        root.children[2].props["bootargs"],
        b"console=ttyAMA0\0earlycon\0"
    );
    assert_eq!(
        root.children[2].props["kaslr-seed"],
        0x1122_3344_5566_7788u64.to_be_bytes()
    );
    assert_eq!(root.children[2].props["raw"], vec![1, 2, 3]);

    // Verify repeated property names are stored once in the strings block.
    assert_eq!(strings.iter().filter(|&&s| s == "compatible").count(), 1);
    assert_eq!(strings.iter().filter(|&&s| s == "reg").count(), 1);
    assert_eq!(
        strings.iter().filter(|&&s| s == "#address-cells").count(),
        1
    );
}
