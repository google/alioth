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

use std::num::NonZero;
use std::path::PathBuf;

use assert_matches::assert_matches;
use serde::Deserialize;
use serde_aco::{FieldHelp, Help, TypedHelp};

#[derive(Help)]
pub struct TestStruct {
    #[serde_aco(hide)]
    /// field1 is a string, hidden
    pub field1: String,
    /// field2 is a number
    pub field2: i32,
}

#[test]
fn test_struct_help() {
    let help = TestStruct::HELP;
    assert_matches!(
        help,
        TypedHelp::Struct {
            name: "TestStruct",
            fields: &[FieldHelp {
                ident: "field2",
                doc: "field2 is a number",
                ty: TypedHelp::Int
            }]
        }
    )
}

#[derive(Help)]
pub enum TestEnum {
    /// Variant1 is hidden
    #[serde_aco(hide)]
    Variant1,
    /// Variant2 has a field
    Variant2 {
        /// f is a u32
        f: u32,
    },
}

#[test]
fn test_enum_help() {
    let help = TestEnum::HELP;
    eprintln!("{:?}", help);
    assert_matches!(
        help,
        TypedHelp::Enum {
            name: "TestEnum",
            variants: &[FieldHelp {
                ident: "Variant2",
                doc: "Variant2 has a field",
                ty: TypedHelp::Struct {
                    name: "TestEnum",
                    fields: &[FieldHelp {
                        ident: "f",
                        doc: "f is a u32",
                        ty: TypedHelp::Int,
                    }],
                },
            }],
        }
    );
}

#[derive(Debug, Deserialize)]
struct CustomAddr;

impl Help for CustomAddr {
    const HELP: TypedHelp = TypedHelp::Custom { desc: "mac" };
}

#[test]
fn test_struct_help_text() {
    #[derive(Help)]
    #[allow(dead_code)]
    struct NamedOpts {
        /// Enable feature
        /// Second line
        enabled: bool,
        /// Count of items
        count: NonZero<u32>,
        /// Ratio value
        ratio: f64,
        /// Label text
        label: String,
        /// Optional list
        items: Option<Vec<u8>>,
        /// Hardware address
        mac: CustomAddr,
        undoc: u16,
    }

    let expected = "\
Configure options
* enabled=<bool>,count=<integer>,ratio=<float>,label=<string>,items=<array<integer>>,mac=<mac>,undoc=<integer>
  - enabled\tEnable feature
           \tSecond line
  - count  \tCount of items
  - ratio  \tRatio value
  - label  \tLabel text
  - items  \tOptional list
  - mac    \tHardware address";
    assert_eq!(
        serde_aco::help_text::<NamedOpts>("Configure options"),
        expected
    );
}

#[test]
fn test_empty_struct_help_text() {
    #[derive(Help)]
    struct Empty {}

    assert_eq!(
        serde_aco::help_text::<Empty>("Empty opts"),
        "Empty opts\n* "
    );
}

#[test]
fn test_flattened_enum_help_text() {
    #[derive(Deserialize, Help)]
    #[allow(dead_code)]
    enum Transport {
        /// TCP address
        #[serde(alias = "tcp")]
        Tcp(String),
        /// Unix socket
        #[serde(alias = "unix")]
        Unix(PathBuf),
    }

    #[derive(Help)]
    #[allow(dead_code)]
    struct Server {
        #[serde_aco(flatten)]
        transport: Transport,
        /// Port number
        port: u16,
    }

    let expected = "\
Server config
* (tcp=<string>|unix=<string>),port=<integer>
  - tcp \tTCP address
  - unix\tUnix socket
  - port\tPort number";
    assert_eq!(serde_aco::help_text::<Server>("Server config"), expected);
}

#[test]
fn test_nested_extra_help_dedup() {
    #[derive(Help)]
    #[allow(dead_code)]
    struct Leaf {
        /// Leaf value
        v: u32,
    }

    #[derive(Deserialize, Help)]
    #[allow(dead_code)]
    enum Mode {
        /// Fast mode
        #[serde(alias = "fast")]
        Fast,
        /// Safe mode
        #[serde(alias = "safe")]
        Safe,
    }

    #[derive(Help)]
    #[allow(dead_code)]
    struct Mid {
        /// Nested leaf
        leaf: Leaf,
    }

    #[derive(Help)]
    #[allow(dead_code)]
    struct Outer {
        /// Primary mid
        first: Mid,
        /// Optional mid
        second: Option<Mid>,
        /// Repeated leaf
        leaves: Vec<Leaf>,
        /// Optional mode
        mode: Option<Mode>,
        /// Extra modes
        modes: Vec<Mode>,
    }

    let expected = "\
Outer config
* first=<Mid>,second=<Mid>,leaves=<array<Leaf>>,mode=<Mode>,modes=<array<Mode>>
  - first \tPrimary mid
  - second\tOptional mid
  - leaves\tRepeated leaf
  - mode  \tOptional mode
  - modes \tExtra modes
# Mid
  * leaf=<Leaf>
    - leaf\tNested leaf
# Leaf
  * v=<integer>
    - v\tLeaf value
# Mode
  * fast\tFast mode
  * safe\tSafe mode";
    assert_eq!(serde_aco::help_text::<Outer>("Outer config"), expected);
}

#[test]
fn test_nested_enum_inlined_struct_variant_help_text() {
    #[derive(Deserialize, Help)]
    #[allow(dead_code)]
    struct Placement {
        /// Parent bridge
        parent: Option<String>,
        /// Slot number
        slot: Option<u8>,
    }

    #[derive(Deserialize, Help)]
    #[allow(dead_code)]
    struct PciTransportSpec {
        /// Bus placement
        placement: Placement,
    }

    #[derive(Deserialize, Help)]
    #[allow(dead_code)]
    struct ExtraOpt {
        /// Option value
        val: u32,
    }

    #[derive(Deserialize, Help)]
    #[allow(dead_code)]
    enum Transport {
        /// PCI transport
        #[serde(alias = "pci")]
        Pci(PciTransportSpec),
        /// Inline struct variant
        #[serde(alias = "custom")]
        Custom {
            /// Nested option
            extra: ExtraOpt,
        },
    }

    #[derive(Help)]
    #[allow(dead_code)]
    struct DeviceSpec {
        /// Device transport
        transport: Transport,
    }

    let expected = "\
Device config
* transport=<Transport>
  - transport\tDevice transport
# Transport
  * pci,placement=<Placement>
    PCI transport
    - placement\tBus placement
  * custom,extra=<ExtraOpt>
    Inline struct variant
    - extra\tNested option
# Placement
  * parent=<string>,slot=<integer>
    - parent\tParent bridge
    - slot  \tSlot number
# ExtraOpt
  * val=<integer>
    - val\tOption value";
    assert_eq!(
        serde_aco::help_text::<DeviceSpec>("Device config"),
        expected
    );
}

#[test]
fn test_nested_flattened_enum_extra_help() {
    #[derive(Deserialize, Help)]
    #[allow(dead_code)]
    struct Endpoint {
        /// Host address
        host: String,
    }

    #[derive(Deserialize, Help)]
    #[allow(dead_code)]
    enum Addr {
        /// Remote endpoint
        #[serde(alias = "remote")]
        Remote(Endpoint),
        /// Local socket path
        #[serde(alias = "local")]
        Local(PathBuf),
    }

    #[derive(Help)]
    #[allow(dead_code)]
    struct Backend {
        #[serde_aco(flatten)]
        addr: Addr,
    }

    #[derive(Help)]
    #[allow(dead_code)]
    struct Wrapper {
        /// Backend config
        backend: Backend,
    }

    let expected = "\
Wrapper config
* backend=<Backend>
  - backend\tBackend config
# Backend
  * (remote=<Endpoint>|local=<string>)
    - remote\tRemote endpoint
    - local \tLocal socket path
# Endpoint
  * host=<string>
    - host\tHost address";
    assert_eq!(serde_aco::help_text::<Wrapper>("Wrapper config"), expected);
}

#[test]
fn test_enum_help_text_variants() {
    #[derive(Deserialize, Help)]
    #[allow(dead_code)]
    enum AllUnit {
        /// First option
        #[serde(alias = "a")]
        A,
        /// Second option
        #[serde(alias = "bb")]
        Bb,
    }

    assert_eq!(
        serde_aco::help_text::<AllUnit>("Pick one"),
        "Pick one\n* a \tFirst option\n* bb\tSecond option"
    );

    #[derive(Help)]
    enum EmptyEnum {}

    assert_eq!(
        serde_aco::help_text::<EmptyEnum>("No choices"),
        "No choices\nNo options available"
    );

    #[derive(Deserialize, Help)]
    #[allow(dead_code)]
    struct Detail {
        /// Detail id
        id: u8,
    }

    #[derive(Deserialize, Help)]
    #[allow(dead_code)]
    enum Mixed {
        /// Unit variant
        #[serde(alias = "none")]
        None,
        /// Struct variant
        #[serde(alias = "cfg")]
        Cfg {
            /// Enable flag
            on: bool,
        },
        /// Wrapped struct
        #[serde(alias = "det")]
        Det(Detail),
        /// String payload
        #[serde(alias = "str")]
        Str(String),
        /// Int payload
        #[serde(alias = "num")]
        Num(u64),
        /// Float payload
        #[serde(alias = "flt")]
        Flt(f32),
        /// Bool payload
        #[serde(alias = "bit")]
        Bit(bool),
        /// Custom payload
        #[serde(alias = "mac")]
        Mac(CustomAddr),
    }

    let expected = "\
Mixed choices
* none
  Unit variant
* cfg,on=<bool>
  Struct variant
  - on\tEnable flag
* det,id=<integer>
  Wrapped struct
  - id\tDetail id
* str,<string>
  String payload
* num,<integer>
  Int payload
* flt,<float>
  Float payload
* bit,<bool>
  Bool payload
* mac,<mac>
  Custom payload";
    assert_eq!(serde_aco::help_text::<Mixed>("Mixed choices"), expected);
}

#[test]
fn test_enum_multiline_variant_docs() {
    #[derive(Deserialize, Help)]
    #[allow(dead_code)]
    enum Mode {
        /// Short doc.
        #[serde(alias = "off")]
        Off,
        /// First line
        /// second line.
        #[serde(alias = "p2p")]
        P2p,
        /// Another doc.
        #[serde(alias = "strict")]
        Strict,
    }

    let expected_unit = "\
Pick mode
* off   \tShort doc.
* p2p   \tFirst line
        \tsecond line.
* strict\tAnother doc.";
    assert_eq!(serde_aco::help_text::<Mode>("Pick mode"), expected_unit);

    #[derive(Deserialize, Help)]
    #[allow(dead_code)]
    enum MixedMulti {
        /// Unit line 1
        /// unit line 2.
        #[serde(alias = "none")]
        None,
        /// Value line 1
        /// value line 2.
        #[serde(alias = "val")]
        Val(u32),
    }

    let expected_mixed = "\
Pick mixed
* none
  Unit line 1
  unit line 2.
* val,<integer>
  Value line 1
  value line 2.";
    assert_eq!(
        serde_aco::help_text::<MixedMulti>("Pick mixed"),
        expected_mixed
    );
}

#[test]
fn test_derive_aliases_and_unit_structs() {
    #[derive(Help)]
    struct UnitStruct;

    #[derive(Help)]
    struct EmptyTuple();

    assert_matches!(UnitStruct::HELP, TypedHelp::Unit);
    assert_matches!(EmptyTuple::HELP, TypedHelp::Unit);

    #[derive(Deserialize, Help)]
    #[allow(dead_code)]
    struct AliasOpts {
        ///
        /// Lowercase tie-break
        #[deprecated = "old"]
        #[serde(alias = "Bar", alias = "bar")]
        baz: u32,
        /// Prefix tie-break
        #[serde(alias = "ac", alias = "ab")]
        ad: u32,
        /// Duplicate alias
        #[serde(alias = "foo")]
        foo: u32,
    }

    assert_matches!(
        AliasOpts::HELP,
        TypedHelp::Struct {
            name: "AliasOpts",
            fields: &[
                FieldHelp {
                    ident: "bar",
                    doc: "Lowercase tie-break",
                    ty: TypedHelp::Int,
                },
                FieldHelp {
                    ident: "ab",
                    doc: "Prefix tie-break",
                    ty: TypedHelp::Int,
                },
                FieldHelp {
                    ident: "foo",
                    doc: "Duplicate alias",
                    ty: TypedHelp::Int,
                },
            ],
        }
    );
}
