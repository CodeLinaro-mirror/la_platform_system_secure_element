// Copyright 2026, The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! This module provides robust unit tests for the ARF ASN.1/DER decoding helper.

use super::asn1::{decode, find_tag, find_tags};
use googletest::{Result, prelude::*, test as gtest};

fn init() {
    crate::test_utils::init(module_path!());
}

#[gtest]
fn test_decode_short_length() -> Result<()> {
    init();
    // Tag: 0x04 (Octet String), Length: 0x0A (10), Value: 10 bytes
    let data = vec![0x04, 0x0A, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 99, 98];
    let decoded = decode(&data);

    assert_that!(decoded.is_some(), eq(true));
    let (tlv, remaining) = decoded.unwrap();
    assert_that!(tlv.tag, eq(0x04));
    assert_that!(tlv.value, eq(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]));
    assert_that!(remaining, eq(&[99, 98]));

    Ok(())
}

#[gtest]
fn test_decode_long_length_1_byte() -> Result<()> {
    init();
    // Tag: 0x04, Length: 0x81 (long form, 1 byte follows), 0x80 (128 bytes)
    let mut data = vec![0x04, 0x81, 0x80];
    data.extend(vec![0xAA; 128]);
    data.extend(vec![99, 98]); // remainder

    let decoded = decode(&data);
    assert_that!(decoded.is_some(), eq(true));
    let (tlv, remaining) = decoded.unwrap();
    assert_that!(tlv.tag, eq(0x04));
    assert_that!(tlv.value.len(), eq(128));
    assert_that!(tlv.value, eq(&vec![0xAA; 128][..]));
    assert_that!(remaining, eq(&[99, 98]));

    Ok(())
}

#[gtest]
fn test_decode_long_length_2_bytes() -> Result<()> {
    init();
    // Tag: 0x04, Length: 0x82 (long form, 2 bytes follow), 0x01, 0x00 (256 bytes)
    let mut data = vec![0x04, 0x82, 0x01, 0x00];
    data.extend(vec![0xBB; 256]);
    data.extend(vec![99, 98]);

    let decoded = decode(&data);
    assert_that!(decoded.is_some(), eq(true));
    let (tlv, remaining) = decoded.unwrap();
    assert_that!(tlv.tag, eq(0x04));
    assert_that!(tlv.value.len(), eq(256));
    assert_that!(tlv.value, eq(&vec![0xBB; 256][..]));
    assert_that!(remaining, eq(&[99, 98]));

    Ok(())
}

#[gtest]
fn test_decode_corrupted_insufficient() -> Result<()> {
    init();
    // Buffer is too short even to decode the length field
    let data = vec![0x04, 0x82, 0x01];
    let decoded = decode(&data);
    assert_that!(decoded.is_none(), eq(true));

    Ok(())
}

#[gtest]
fn test_decode_corrupted_truncated() -> Result<()> {
    init();
    // Declares length 10 but buffer only contains 5 bytes of value
    let data = vec![0x04, 0x0A, 1, 2, 3, 4, 5];
    let decoded = decode(&data);
    assert_that!(decoded.is_none(), eq(true));

    Ok(())
}

#[gtest]
fn test_find_tag_primitive() -> Result<()> {
    init();
    // Construct: 0x30 (constructed), Length: 14
    // Nested Tag 1: 0x04, Length: 4, Value: [1, 2, 3, 4]
    // Nested Tag 2: 0x02, Length: 2, Value: [9, 8]
    let data = vec![0x30, 0x0A, 0x04, 0x04, 1, 2, 3, 4, 0x02, 0x02, 9, 8];

    let match_tag2 = find_tag(&data, 0x02);
    assert_that!(match_tag2.is_some(), eq(true));
    let tlv = match_tag2.unwrap();
    assert_that!(tlv.tag, eq(0x02));
    assert_that!(tlv.value, eq(&[9, 8]));

    Ok(())
}

#[gtest]
fn test_find_tag_constructed_nested() -> Result<()> {
    init();
    // Outer Folder: 0xE2 (Constructed, bit 6 set), Length: 12
    // Middle Folder: 0xE1 (Constructed), Length: 6
    // Target File: 0x4F (Primitive AID), Length: 4, Value: [0xA0, 0x00, 0x00, 0x04]
    let data = vec![0xE2, 0x0C, 0xE1, 0x06, 0x4F, 0x04, 0xA0, 0x00, 0x00, 0x04, 0x99, 0x02, 9, 8];

    let match_aid = find_tag(&data, 0x4F);
    assert_that!(match_aid.is_some(), eq(true));
    let tlv = match_aid.unwrap();
    assert_that!(tlv.tag, eq(0x4F));
    assert_that!(tlv.value, eq(&[0xA0, 0x00, 0x00, 0x04]));

    Ok(())
}

#[gtest]
fn test_find_tags_multiple() -> Result<()> {
    init();
    // Outer Folder: 0x30, Length: 12
    // Tag 1: 0x04, Length: 2, Value: [1, 2]
    // Tag 2: 0x02, Length: 2, Value: [9, 8]
    // Tag 3: 0x04, Length: 2, Value: [3, 4]
    let data = vec![0x30, 0x0C, 0x04, 0x02, 1, 2, 0x02, 0x02, 9, 8, 0x04, 0x02, 3, 4];

    let results = find_tags(&data, 0x04);
    assert_that!(results.len(), eq(2));
    assert_that!(results[0].tag, eq(0x04));
    assert_that!(results[0].value, eq(&[1, 2]));
    assert_that!(results[1].tag, eq(0x04));
    assert_that!(results[1].value, eq(&[3, 4]));

    Ok(())
}

#[gtest]
fn test_find_tag_highly_nested_robustness() -> Result<()> {
    init();
    // Construct a deeply nested TLV structure:
    // 10 levels of nested Constructed sequence folders (0x30),
    // wrapping a target primitive tag 0x04 (length 2, value [9, 9]) at the absolute core.
    let mut payload = vec![0x04, 0x02, 9, 9];
    for _ in 0..10 {
        let len = payload.len();
        let mut next_folder = vec![0x30, len as u8];
        next_folder.extend(payload);
        payload = next_folder;
    }

    let match_target = find_tag(&payload, 0x04);
    assert_that!(match_target.is_some(), eq(true));
    let tlv = match_target.unwrap();
    assert_that!(tlv.tag, eq(0x04));
    assert_that!(tlv.value, eq(&[9, 9]));

    Ok(())
}

#[gtest]
fn test_find_tag_corrupt_sibling_recovery() -> Result<()> {
    init();
    // Folder: 0x30 (constructed), Length: 12
    // Sibling 1 (Corrupt): Tag 0x04, Length 100 (long length/out of bounds), but buffer ends immediately
    // Sibling 2 (Valid Target): Tag 0x02, Length 2, Value [9, 8]
    // Sibling 1 will fail to decode, and remainder processing will terminate gracefully.
    let data = vec![0x30, 0x0C, 0x04, 0x64, 1, 2, 0x02, 0x02, 9, 8];

    // Verify the parser terminates gracefully on corrupt siblings without panics or memory violations.
    let match_target = find_tag(&data, 0x02);
    assert_that!(match_target.is_none(), eq(true));

    Ok(())
}

#[gtest]
fn test_decode_path_only() -> Result<()> {
    init();
    // Path SEQUENCE: 30 04 04 02 42 00
    let raw_path = vec![0x30, 0x04, 0x04, 0x02, 0x42, 0x00];
    let decoded = <super::asn1::Path as der::Decode>::from_der(&raw_path);
    assert_that!(decoded.is_ok(), eq(true));
    let path = decoded.unwrap();
    assert_that!(path.path.as_bytes(), eq(&[0x42, 0x00]));
    assert_that!(path.index.is_none(), eq(true));
    assert_that!(path.length.is_none(), eq(true));
    Ok(())
}

#[gtest]
fn test_decode_oid_do_only() -> Result<()> {
    init();
    // OidDo SEQUENCE: 30 12 06 0a 2a 86 48 86 fc 6b 81 48 01 01 30 04 04 02 42 00
    let raw_oid_do = vec![
        0x30, 0x12, 0x06, 0x0A, 0x2A, 0x86, 0x48, 0x86, 0xFC, 0x6B, 0x81, 0x48, 0x01, 0x01, 0x30,
        0x04, 0x04, 0x02, 0x42, 0x00,
    ];
    let decoded = <super::asn1::OidDo as der::Decode>::from_der(&raw_oid_do);
    assert_that!(decoded.is_ok(), eq(true));
    Ok(())
}

#[gtest]
fn test_decode_real_dodf_entry_gp_ac() -> Result<()> {
    init();
    // Entry 4 (GP SE Acc Ctl) from Blazer SIM1 DODF:
    // Tag A1, Length 41 (0x29).
    // Value: 30 00 30 0f 0c 0d 47 50 20 53 45 20 41 63 63 20 43 74 6c a1 14 30 12 06 0a 2a 86 48 86 fc 6b 81 48 01 01 30 04 04 02 42 00
    let raw_entry_value = vec![
        0x30, 0x00, // common_attr: empty SEQUENCE (AnyRef)
        0x30, 0x0F, // class_attr: CommonDataObjectAttributes SEQUENCE of 15 bytes (AnyRef)
        0x0C, 0x0D, 0x47, 0x50, 0x20, 0x53, 0x45, 0x20, 0x41, 0x63, 0x63, 0x20, 0x43, 0x74,
        0x6c, // label "GP SE Acc Ctl"
        0xA1, 0x14, // type_attr: explicit [1] OidDo SEQUENCE of 20 bytes
        0x30, 0x12, // SEQUENCE of 18 bytes inside A1
        0x06, 0x0A, 0x2A, 0x86, 0x48, 0x86, 0xFC, 0x6B, 0x81, 0x48, 0x01,
        0x01, // OID 1.2.840.114283.200.1.1
        0x30, 0x04, // value: Path SEQUENCE of 4 bytes
        0x04, 0x02, 0x42, 0x00, // path: OctetString "4200"
    ];

    let decoded = super::asn1::decode_dodf_entry(&raw_entry_value);
    assert_that!(decoded.is_some(), eq(true));
    let entry = decoded.unwrap();

    let gp_ac_oid = &[0x2A, 0x86, 0x48, 0x86, 0xFC, 0x6B, 0x81, 0x48, 0x01, 0x01];
    assert_that!(entry.type_attr.id.as_bytes(), eq(gp_ac_oid));
    assert_that!(entry.type_attr.value.path.as_bytes(), eq(&[0x42, 0x00]));

    Ok(())
}
