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

use assert_matches::assert_matches;
use rstest::rstest;

use crate::objects::{self, Error};

#[test]
fn test_parse_objects_valid() {
    assert_eq!(objects::parse_objects(&[]).unwrap(), HashMap::new());

    let args = vec![
        "id_blk,/path/to/disk,2024.img".to_owned(),
        "id_fs,/path/to/socket=1".to_owned(),
        "id_none".to_owned(),
        "id_empty,".to_owned(),
    ];
    assert_eq!(
        objects::parse_objects(&args).unwrap(),
        HashMap::from([
            ("id_blk", "/path/to/disk,2024.img"),
            ("id_fs", "/path/to/socket=1"),
            ("id_none", ""),
            ("id_empty", ""),
        ])
    );
}

#[rstest]
#[case("foo,bar", "foo")]
#[case("", "")]
#[case("ID_1,val", "ID_1")]
#[case("no_prefix", "no_prefix")]
fn test_parse_objects_invalid_key(#[case] raw: &str, #[case] expected_key: &str) {
    let args = vec![raw.to_owned()];
    assert_matches!(
        objects::parse_objects(&args),
        Err(Error::InvalidKey { key, .. }) if key == expected_key
    );
}

#[test]
fn test_parse_objects_duplicate_key() {
    let args = vec!["id_a,first".to_owned(), "id_a,second".to_owned()];
    assert_matches!(
        objects::parse_objects(&args),
        Err(Error::DuplicateKey { key, .. }) if key == "id_a"
    );
}
