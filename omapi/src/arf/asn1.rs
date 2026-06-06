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

//! This module provides a streamlined ASN.1/DER decoder for parsing PKCS#15 structures
//! utilizing the standard AOSP `libder` library.

use der::{
    Reader, Sequence, SliceReader, Tagged,
    asn1::{AnyRef, ObjectIdentifier, OctetString},
};

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct Path {
    pub path: OctetString,
    pub index: Option<u16>,
    #[asn1(context_specific = "0", optional = "true")]
    pub length: Option<u16>,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct Odf {
    #[asn1(context_specific = "0", optional = "true")]
    pub private_keys: Option<Path>,
    #[asn1(context_specific = "1", optional = "true")]
    pub public_keys: Option<Path>,
    #[asn1(context_specific = "2", optional = "true")]
    pub trusted_public_keys: Option<Path>,
    #[asn1(context_specific = "3", optional = "true")]
    pub secret_keys: Option<Path>,
    #[asn1(context_specific = "4", optional = "true")]
    pub certificates: Option<Path>,
    #[asn1(context_specific = "5", optional = "true")]
    pub trusted_certificates: Option<Path>,
    #[asn1(context_specific = "6", optional = "true")]
    pub useful_certificates: Option<Path>,
    #[asn1(context_specific = "7", optional = "true")]
    pub data_objects: Option<Path>, // DODF path
    #[asn1(context_specific = "8", optional = "true")]
    pub auth_objects: Option<Path>,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct OidDo {
    pub id: ObjectIdentifier,
    pub value: Path,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DodfEntry<'a> {
    pub common_attr: AnyRef<'a>,
    pub class_attr: AnyRef<'a>,
    pub subclass_attr: Option<AnyRef<'a>>,
    pub type_attr: OidDo,
}

/// ASN.1 Context-Specific Tag 0 (Constructed) - subclass_attr
const CONTEXT_CONSTRUCTED_0: u8 = 0xA0;
/// ASN.1 Context-Specific Tag 0 (Primitive) - subclass_attr
const CONTEXT_PRIMITIVE_0: u8 = 0x80;
/// ASN.1 Context-Specific Tag 1 (Constructed) - type_attr
const CONTEXT_CONSTRUCTED_1: u8 = 0xA1;
/// ASN.1 Context-Specific Tag 1 (Primitive) - type_attr
const CONTEXT_PRIMITIVE_1: u8 = 0x81;

/// Resiliently decodes a DodfEntry from a raw DER slice containing its fields.
pub fn decode_dodf_entry<'a>(data: &'a [u8]) -> Option<DodfEntry<'a>> {
    let mut reader = match SliceReader::new(data) {
        Ok(r) => r,
        Err(_) => return None,
    };
    let common_attr = reader.decode::<AnyRef<'a>>().ok()?;
    let class_attr = reader.decode::<AnyRef<'a>>().ok()?;

    let mut subclass_attr = None;
    let mut type_attr_opt = None;

    while !reader.is_finished() {
        let any = match reader.decode::<AnyRef<'a>>() {
            Ok(a) => a,
            Err(_) => break,
        };
        match any.tag().octet() {
            CONTEXT_CONSTRUCTED_0 | CONTEXT_PRIMITIVE_0 => {
                subclass_attr = Some(any);
            }
            CONTEXT_CONSTRUCTED_1 | CONTEXT_PRIMITIVE_1 => {
                if let Ok(oid_do) = <OidDo as der::Decode>::from_der(any.value()) {
                    type_attr_opt = Some(oid_do);
                }
                break;
            }
            _ => break,
        }
    }

    let type_attr = type_attr_opt?;
    Some(DodfEntry { common_attr, class_attr, subclass_attr, type_attr })
}

/// Represents a decoded ASN.1 TLV (Tag-Length-Value) triplet.
#[derive(Debug, PartialEq, Eq)]
pub struct Tlv<'a> {
    /// The ASN.1 identifier/tag byte.
    pub tag: u8,
    /// The decoded raw value bytes.
    pub value: &'a [u8],
}

impl<'a> From<AnyRef<'a>> for Tlv<'a> {
    fn from(any: AnyRef<'a>) -> Self {
        Self { tag: any.tag().octet(), value: any.value() }
    }
}

/// Decodes the first ASN.1 TLV triplet from the given data.
/// Returns the triplet and the remaining unparsed data.
pub fn decode(data: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    let mut reader = SliceReader::new(data).ok()?;
    let any = reader.decode::<AnyRef<'_>>().ok()?;
    let remaining_len = usize::try_from(reader.remaining_len()).ok()?;
    let remaining = &data[(data.len() - remaining_len)..];
    Some((Tlv::from(any), remaining))
}

/// Recursively finds the first nested TLV with the specified tag.
pub fn find_tag<'a>(data: &'a [u8], target_tag: u8) -> Option<Tlv<'a>> {
    let mut reader = SliceReader::new(data).ok()?;
    while !reader.is_finished() {
        let any = reader.decode::<AnyRef<'a>>().ok()?;
        if any.tag().octet() == target_tag {
            return Some(Tlv::from(any));
        }
        if any.tag().is_constructed() {
            if let Some(found) = find_tag(any.value(), target_tag) {
                return Some(found);
            }
        }
    }
    None
}

/// Recursively finds all nested TLVs with the specified tag.
pub fn find_tags<'a>(data: &'a [u8], target_tag: u8) -> Vec<Tlv<'a>> {
    let mut results = Vec::new();
    let mut reader = match SliceReader::new(data) {
        Ok(r) => r,
        Err(_) => return results,
    };

    while !reader.is_finished() {
        let any = match reader.decode::<AnyRef<'a>>() {
            Ok(a) => a,
            Err(_) => break,
        };

        if any.tag().octet() == target_tag {
            results.push(Tlv::from(any));
        }

        if any.tag().is_constructed() {
            results.extend(find_tags(any.value(), target_tag));
        }
    }
    results
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Fcp {
    pub size: Option<usize>,
    pub allocated_size: Option<usize>,
    pub descriptor: Option<Vec<u8>>,
}

/// FCP File Size Tag (ISO 7816-4 / ETSI TS 102 221)
const FCP_FILE_SIZE_TAG: u8 = 0x80;
/// FCP Total File Size Tag (ISO 7816-4 / ETSI TS 102 221)
const FCP_TOTAL_FILE_SIZE_TAG: u8 = 0x81;
/// FCP File Descriptor Tag (ISO 7816-4 / ETSI TS 102 221)
const FCP_FILE_DESCRIPTOR_TAG: u8 = 0x82;

impl Fcp {
    /// Sequentially decodes FCP sibling TLVs in an order-agnostic manner.
    pub fn decode(data: &[u8]) -> Option<Self> {
        let mut fcp = Self { size: None, allocated_size: None, descriptor: None };
        let mut current = data;
        while !current.is_empty() {
            let (tlv, remaining) = decode(current)?;
            match tlv.tag {
                FCP_FILE_SIZE_TAG => {
                    fcp.size = decode_be_integer(tlv.value);
                }
                FCP_TOTAL_FILE_SIZE_TAG => {
                    fcp.allocated_size = decode_be_integer(tlv.value);
                }
                FCP_FILE_DESCRIPTOR_TAG => {
                    fcp.descriptor = Some(tlv.value.to_vec());
                }
                _ => {} // Ignore other tags
            }
            current = remaining;
        }
        Some(fcp)
    }
}

/// Helper to decode big-endian byte slices into usize integer.
pub(crate) fn decode_be_integer(bytes: &[u8]) -> Option<usize> {
    match bytes.len() {
        1 => Some(bytes[0] as usize),
        2 => Some(u16::from_be_bytes([bytes[0], bytes[1]]) as usize),
        3 => Some(((bytes[0] as usize) << 16) | ((bytes[1] as usize) << 8) | (bytes[2] as usize)),
        4 => Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize),
        _ => None,
    }
}
