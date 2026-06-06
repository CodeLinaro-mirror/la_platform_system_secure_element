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

//! This module defines the ARF (Access Rule File) implementation, following the PKCS#15
//! standard for retrieving access rules from the SIM filesystem.

mod asn1;

#[cfg(test)]
mod test;

use crate::ara::Rule;
use crate::terminal::{ChannelId, Terminal};
use crate::utils::{binder_exception, create_exception_status};
use binder::ExceptionCode::ILLEGAL_STATE;
use binder::Result;
use der::{Encode, Tag};
use log::{error, info, warn};

/// Path of the EF_ODF file (0x5031)
const EF_ODF_PATH: &[u8] = &[0x50, 0x31];
/// Padding byte used at the end of files in SIM cards
const EF_PADDING_BYTE: u8 = 0xFF;
/// Maximum data payload length for a single APDU command
const MAX_APDU_PAYLOAD_LEN: usize = 253;
/// Minimum SELECT response length for legacy SIM cards
const SIM_SELECT_RESPONSE_MIN_LEN: usize = 15;
/// Standard length of a refresh tag (8 bytes)
const REFRESH_TAG_LEN: usize = 8;

// ASN.1/DER Context-Specific Tags
const TAG_CONTEXT_CONSTRUCTED_0: u8 = 0xA0;
const TAG_CONTEXT_CONSTRUCTED_1: u8 = 0xA1;

// ISO 7816-4 / PKCS#15 Target Reference Tags
const TAG_DODF: u8 = 0xA7;
const TAG_AID_REF: u8 = 0x4F;
const TAG_AID_REF_C0: u8 = 0xC0;

// Minimum and Maximum AID lengths per ISO/IEC 7816-5
const MIN_AID_LEN: usize = 5;
const MAX_AID_LEN: usize = 16;
// Standard File ID length (2 bytes)
const FILE_ID_LEN: usize = 2;

/// AID of the PKCS#15 ADF
pub const PKCS15_AID: &[u8] =
    &[0xA0, 0x00, 0x00, 0x00, 0x63, 0x50, 0x4B, 0x43, 0x53, 0x2D, 0x31, 0x35];

/// AID of the GPAC ARF (Legacy)
pub const GPAC_ARF_AID: &[u8] =
    &[0xA0, 0x00, 0x00, 0x00, 0x18, 0x47, 0x50, 0x41, 0x43, 0x2D, 0x31, 0x35];

/// OID of GlobalPlatform SE Access Control
const GP_AC_OID: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xFC, 0x6B, 0x81, 0x48, 0x01, 0x01];

// GSM 11.11 SELECT Response Header Offsets (2G SIM)
const SIM_FILE_SIZE_OFFSET: usize = 2;
const SIM_FILE_TYPE_OFFSET: usize = 6;
const SIM_FILE_STRUCTURE_OFFSET: usize = 13;
const SIM_RECORD_SIZE_OFFSET: usize = 14;

// GSM 11.11 Field Values
const SIM_FILE_TYPE_EF: u8 = 0x04;
const SIM_STRUCT_TRANSPARENT: u8 = 0x00;
const SIM_STRUCT_LINEAR_FIXED: u8 = 0x01;

// ISO/IEC 7816-4 FCP (File Control Parameters) TLV Tags
const FCP_TEMPLATE_TAG: u8 = 0x62; // Constructed FCP template tag

// ETSI TS 102 221 USIM File Descriptor (FD) Byte Masks and Values
const USIM_FD_STRUCTURE_MASK: u8 = 0x07; // Mask for file structure bits (b3-b1)
const USIM_FD_STRUCT_TRANSPARENT: u8 = 0x01; // Transparent structure value
const USIM_FD_STRUCT_LINEAR_FIXED: u8 = 0x02; // Linear Fixed structure value

// USIM File Descriptor Record Size slicing offsets (ETSI TS 102 221)
const USIM_FD_RECORD_SIZE_START: usize = 2;
const USIM_FD_RECORD_SIZE_END: usize = 4;
const USIM_FD_MIN_LENGTH_FOR_RECORD_SIZE: usize = 4;
const USIM_FD_RECORD_COUNT_INDEX: usize = 4;
const USIM_FD_MIN_LENGTH_FOR_RECORD_COUNT: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileType {
    Ef,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileStructure {
    Transparent,
    LinearFixed,
    Unknown,
}

struct FileDescriptor {
    pub file_type: FileType,
    pub structure: FileStructure,
    pub record_size: Option<usize>,
    pub record_count: Option<usize>,
}

impl FileDescriptor {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() {
            return None;
        }
        let fd_byte = bytes[0];
        let structure = match fd_byte & USIM_FD_STRUCTURE_MASK {
            USIM_FD_STRUCT_TRANSPARENT => FileStructure::Transparent,
            USIM_FD_STRUCT_LINEAR_FIXED => FileStructure::LinearFixed,
            _ => FileStructure::Unknown,
        };

        let mut record_size = None;
        let mut record_count = None;
        if bytes.len() >= USIM_FD_MIN_LENGTH_FOR_RECORD_SIZE
            && structure == FileStructure::LinearFixed
        {
            record_size =
                asn1::decode_be_integer(&bytes[USIM_FD_RECORD_SIZE_START..USIM_FD_RECORD_SIZE_END]);
        }

        if bytes.len() >= USIM_FD_MIN_LENGTH_FOR_RECORD_COUNT
            && structure == FileStructure::LinearFixed
        {
            record_count = Some(bytes[USIM_FD_RECORD_COUNT_INDEX] as usize);
        }

        Some(Self { file_type: FileType::Ef, structure, record_size, record_count })
    }
}

/// Represents an Elementary File (EF) on the Secure Element.
struct File {
    file_id: u16,
    file_type: FileType,
    structure: FileStructure,
    size: usize,
    record_size: usize,
    nb_records: usize,
}

impl File {
    fn new() -> Self {
        Self {
            file_id: 0,
            file_type: FileType::Unknown,
            structure: FileStructure::Unknown,
            size: 0,
            record_size: 0,
            nb_records: 0,
        }
    }

    /// Selects a file by path.
    fn select(
        &mut self,
        terminal: &mut Terminal,
        channel_id: ChannelId,
        path: &[u8],
    ) -> Result<()> {
        if path.is_empty() || !path.len().is_multiple_of(2) {
            return Err(create_exception_status(
                ILLEGAL_STATE,
                &format!("Invalid path length: {}", path.len()),
            ));
        }

        let mut last_response = Vec::new();
        for chunk in path.chunks(2) {
            let fid_hi = chunk[0];
            let fid_lo = chunk[1];
            self.file_id = u16::from_be_bytes([fid_hi, fid_lo]);

            info!("Selecting File ID: {:04X}", self.file_id);
            let cmd = ApduCommand::select_file(self.file_id).to_bytes();
            let response = terminal.transmit(channel_id, &cmd, false)?;
            info!(
                "Select response [{}]: {:02X?}",
                hex::encode(&cmd),
                response.non_zeroizing_status()
            );
            last_response = response.risky_data().to_vec();
        }

        self.decode_file_properties(&last_response);
        Ok(())
    }

    fn decode_file_properties(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        info!("Decoding file properties: {}", hex::encode(data));
        if data[0] == FCP_TEMPLATE_TAG {
            self.decode_usim_file_props(data);
        } else {
            self.decode_sim_file_props(data);
        }
    }

    fn decode_sim_file_props(&mut self, data: &[u8]) {
        if data.len() < SIM_SELECT_RESPONSE_MIN_LEN {
            warn!("SIM FCP data too short: {}", data.len());
            return;
        }
        if data[SIM_FILE_TYPE_OFFSET] == SIM_FILE_TYPE_EF {
            self.file_type = FileType::Ef;
        }
        self.structure = match data[SIM_FILE_STRUCTURE_OFFSET] {
            SIM_STRUCT_TRANSPARENT => FileStructure::Transparent,
            SIM_STRUCT_LINEAR_FIXED => FileStructure::LinearFixed,
            _ => FileStructure::Unknown,
        };
        self.size = u16::from_be_bytes([data[SIM_FILE_SIZE_OFFSET], data[SIM_FILE_SIZE_OFFSET + 1]])
            as usize;
        info!(
            "Decoded SIM EF: type={:?}, structure={:?}, size={}",
            self.file_type, self.structure, self.size
        );
        if self.file_type == FileType::Ef && self.structure != FileStructure::Transparent {
            self.record_size = data[SIM_RECORD_SIZE_OFFSET] as usize;
            if self.record_size > 0 {
                self.nb_records = self.size / self.record_size;
            }
            info!(
                "Linear fixed EF: record_size={}, nb_records={}",
                self.record_size, self.nb_records
            );
        }
    }

    fn decode_usim_file_props(&mut self, data: &[u8]) {
        // The USIM select response payload is encapsulated in an FCP Template (Tag 0x62)
        if data.is_empty() || data[0] != FCP_TEMPLATE_TAG {
            return;
        }

        // Parse FCP Template TLV first to get the FCP TLVs payload
        let fcp_payload = match asn1::decode(data) {
            Some((tlv, _)) => tlv.value,
            None => return,
        };

        // STRICT TYPE-SAFE SEQUENTIAL DECODING: Decode standard FCP properties
        let fcp = match asn1::Fcp::decode(fcp_payload) {
            Some(parsed) => parsed,
            None => {
                error!("Failed to parse USIM FCP parameters");
                return;
            }
        };

        // Prioritize actual file size (payload size) over physical allocated size
        if let Some(size) = fcp.size.or(fcp.allocated_size) {
            self.size = size;
        }

        // Parse File Descriptor
        if let Some(desc_bytes) = fcp.descriptor {
            if let Some(fd) = FileDescriptor::decode(&desc_bytes) {
                self.file_type = fd.file_type;
                self.structure = fd.structure;
                if let Some(record_size) = fd.record_size {
                    self.record_size = record_size;
                    if self.record_size > 0 {
                        let calculated_nb_records = self.size / self.record_size;
                        self.nb_records = match fd.record_count {
                            Some(explicit_count) if explicit_count > 0 => {
                                std::cmp::min(calculated_nb_records, explicit_count)
                            }
                            _ => calculated_nb_records,
                        };
                    }
                }
            }
        }

        info!(
            "Decoded USIM EF: type={:?}, structure={:?}, size={}, record_size={}",
            self.file_type, self.structure, self.size, self.record_size
        );
    }

    fn read_binary(
        &self,
        terminal: &mut Terminal,
        channel_id: ChannelId,
        mut offset: usize,
        mut nb_bytes: usize,
    ) -> Result<Vec<u8>> {
        info!("Reading binary EF: id={:04X}, offset={}, length={}", self.file_id, offset, nb_bytes);
        let mut result = Vec::with_capacity(nb_bytes);
        while nb_bytes > 0 {
            let chunk_len = std::cmp::min(nb_bytes, MAX_APDU_PAYLOAD_LEN);
            let cmd = ApduCommand::read_binary(offset, chunk_len).to_bytes();
            let response = terminal.transmit(channel_id, &cmd, false)?;
            info!(
                "Read response [{}]: status={:02X?}, data_len={}",
                hex::encode(&cmd),
                response.non_zeroizing_status(),
                response.data_len()
            );

            if !response.successful() {
                return Err(create_exception_status(
                    ILLEGAL_STATE,
                    &format!("Read binary failed: {:02X?}", response.non_zeroizing_status()),
                ));
            }

            let data = response.risky_data();
            let actual_copy_len = std::cmp::min(data.len(), chunk_len);
            result.extend_from_slice(&data[..actual_copy_len]);

            offset += actual_copy_len;
            nb_bytes -= actual_copy_len;
            if actual_copy_len == 0 {
                break;
            }
        }
        Ok(result)
    }

    fn read_record(
        &self,
        terminal: &mut Terminal,
        channel_id: ChannelId,
        record_id: usize,
    ) -> Result<Vec<u8>> {
        info!(
            "Reading record: id={:04X}, record_id={}, record_size={}",
            self.file_id, record_id, self.record_size
        );
        let cmd = ApduCommand::read_record(record_id, self.record_size).to_bytes();
        let response = terminal.transmit(channel_id, &cmd, false)?;
        info!(
            "Read record response [{}]: status={:02X?}, data_len={}",
            hex::encode(&cmd),
            response.non_zeroizing_status(),
            response.data_len()
        );

        if !response.successful() {
            return Err(create_exception_status(
                ILLEGAL_STATE,
                &format!("Read record failed: {:02X?}", response.non_zeroizing_status()),
            ));
        }

        let data = response.risky_data();
        if data.len() != self.record_size {
            error!(
                "Record size mismatch for EF {:04X}: expected {}, got {}",
                self.file_id,
                self.record_size,
                data.len()
            );
            return Err(create_exception_status(
                ILLEGAL_STATE,
                &format!("Record size mismatch: expected {}, got {}", self.record_size, data.len()),
            ));
        }
        Ok(data.to_vec())
    }
}

/// Handles PKCS#15 filesystem traversal.
pub struct PKCS15Handler {
    channel_id: ChannelId,
}

impl PKCS15Handler {
    /// Construct a new PKCS#15 directory handler bound to the specified channel.
    pub fn new(channel_id: ChannelId) -> Self {
        Self { channel_id }
    }

    /// Entry point for loading ARF rules.
    pub fn load_rules(&self, terminal: &mut Terminal) -> Result<(Vec<Rule>, Option<[u8; 8]>)> {
        info!("Loading ARF rules for {} on channel {}", terminal.name(), self.channel_id.0);
        self.traverse_filesystem(terminal)
    }

    fn traverse_filesystem(&self, terminal: &mut Terminal) -> Result<(Vec<Rule>, Option<[u8; 8]>)> {
        let mut all_rules = Vec::new();

        // Stage 1: Read ODF Index File (5031)
        info!("Analyzing EF_ODF (5031)");
        let mut odf = File::new();
        odf.select(terminal, self.channel_id, EF_ODF_PATH)?;
        if odf.size == 0 {
            return Ok((Vec::new(), None));
        }
        let odf_data = odf.read_binary(terminal, self.channel_id, 0, odf.size)?;

        // Trim trailing padding from ODF file
        let mut trimmed_odf_len = odf_data.len();
        while trimmed_odf_len > 0 && odf_data[trimmed_odf_len - 1] == EF_PADDING_BYTE {
            trimmed_odf_len -= 1;
        }
        let trimmed_odf_data = &odf_data[..trimmed_odf_len];

        // STRICT TYPE-SAFE PARSING: Decode standard PKCS#15 ODF structure, with resilient fallback
        let dodf_path_ref = match <asn1::Odf as der::Decode>::from_der(trimmed_odf_data) {
            Ok(parsed) => parsed.data_objects,
            Err(e) => {
                warn!(
                    "Failed to parse EF_ODF using standard DER structure: {:?}. Attempting resilient fallback.",
                    e
                );
                if let Some(tlv) = asn1::find_tag(trimmed_odf_data, TAG_DODF) {
                    match <asn1::Path as der::Decode>::from_der(tlv.value) {
                        Ok(path) => Some(path),
                        Err(err) => {
                            error!("Failed to decode resilient DODF Path: {:?}", err);
                            None
                        }
                    }
                } else {
                    None
                }
            }
        };

        let dodf_path_ref = dodf_path_ref.ok_or_else(|| {
            error!(
                "Missing or invalid DODF pointer (tag [7]/0xA7) in ODF data: {}",
                hex::encode(&odf_data)
            );
            create_exception_status(ILLEGAL_STATE, "Missing DODF pointer")
        })?;
        let dodf_path = dodf_path_ref.path.as_bytes();

        // Stage 2: Read DODF Filesystem Map
        info!("Reading DODF at path: {}", hex::encode(dodf_path));
        let mut dodf = File::new();
        dodf.select(terminal, self.channel_id, dodf_path)?;
        if dodf.size == 0 {
            return Ok((Vec::new(), None));
        }
        let dodf_data = dodf.read_binary(terminal, self.channel_id, 0, dodf.size)?;
        info!("DODF Data ({} bytes): {}", dodf.size, hex::encode(&dodf_data));

        // Trim trailing padding from DODF file
        let mut trimmed_dodf_len = dodf_data.len();
        while trimmed_dodf_len > 0 && dodf_data[trimmed_dodf_len - 1] == EF_PADDING_BYTE {
            trimmed_dodf_len -= 1;
        }
        let trimmed_dodf_data = &dodf_data[..trimmed_dodf_len];

        // Stage 3: Resolve ACMain Rules Path
        // The DODF is a list of entries. We must find the entry that contains the
        // GlobalPlatform SE Access Control OID and extract its Path.
        let mut acmain_path = None;

        let mut current_data = trimmed_dodf_data;
        while !current_data.is_empty() {
            let (tlv, remaining) = match asn1::decode(current_data) {
                Some(val) => val,
                None => break,
            };

            let entry_opt = match tlv.tag {
                TAG_CONTEXT_CONSTRUCTED_1 => {
                    // Value of A1 is the raw fields of DodfEntry
                    asn1::decode_dodf_entry(tlv.value)
                }
                0x30 => {
                    // SEQUENCE: value contains raw fields of DodfEntry
                    asn1::decode_dodf_entry(tlv.value)
                }
                _ => None, // Ignore other top-level tags
            };

            if let Some(entry) = entry_opt {
                if entry.type_attr.id.as_bytes() == GP_AC_OID {
                    info!("Found GP SE Access Control entry in DODF");
                    acmain_path = Some(entry.type_attr.value.path.as_bytes().to_vec());
                    break;
                }
            }

            current_data = remaining;
        }

        let acmain_path = acmain_path.ok_or_else(|| {
            error!("GP SE Access Control path not found in DODF");
            create_exception_status(ILLEGAL_STATE, "Missing ACMain path")
        })?;
        let acmain_path_vec = acmain_path;
        let acmain_path = acmain_path_vec.as_slice();
        // Step 2c: Read ACMain
        info!("Reading ACMain at path: {}", hex::encode(acmain_path));
        let mut acmain = File::new();
        acmain.select(terminal, self.channel_id, acmain_path)?;
        if acmain.size == 0 {
            return Ok((Vec::new(), None));
        }
        let acmain_data = acmain.read_binary(terminal, self.channel_id, 0, acmain.size)?;
        info!("ACMain Data ({} bytes): {}", acmain.size, hex::encode(&acmain_data));

        // Decode ACMain: Sequence { RefreshTag (8 bytes), PathAttributes }
        let (acmain_tlv, _) = asn1::decode(&acmain_data).ok_or_else(|| {
            error!("Failed to decode ACMain sequence");
            create_exception_status(ILLEGAL_STATE, "Invalid ACMain format")
        })?;

        if acmain_tlv.tag != Tag::Sequence.octet() {
            error!("ACMain does not start with a Sequence tag (0x30)");
            return binder_exception(ILLEGAL_STATE, "Invalid ACMain tag");
        }

        let acmain_inner = acmain_tlv.value;

        // 1. Extract Refresh Tag (8-byte OctetString)
        let (refresh_tag_tlv, remaining) = asn1::decode(acmain_inner).ok_or_else(|| {
            error!("Failed to decode Refresh Tag in ACMain");
            create_exception_status(ILLEGAL_STATE, "Missing Refresh Tag")
        })?;

        if refresh_tag_tlv.tag != Tag::OctetString.octet()
            || refresh_tag_tlv.value.len() != REFRESH_TAG_LEN
        {
            error!(
                "Invalid Refresh Tag: tag={:02X}, len={}",
                refresh_tag_tlv.tag,
                refresh_tag_tlv.value.len()
            );
            return binder_exception(ILLEGAL_STATE, "Invalid Refresh Tag format");
        }

        let mut refresh_tag = [0u8; REFRESH_TAG_LEN];
        refresh_tag.copy_from_slice(refresh_tag_tlv.value);
        let refresh_tag = Some(refresh_tag);

        // 2. Extract ACRules path from PathAttributes
        let (path_attr_tlv, _) = asn1::decode(remaining).ok_or_else(|| {
            error!("Failed to decode PathAttributes in ACMain");
            create_exception_status(ILLEGAL_STATE, "Missing PathAttributes")
        })?;

        let acrules_path = asn1::find_tag(path_attr_tlv.value, Tag::OctetString.octet())
            .ok_or_else(|| {
                error!("Missing ACRules path in PathAttributes");
                create_exception_status(ILLEGAL_STATE, "Missing ACRules path")
            })?
            .value;

        // Step 2d: Read ACRules
        info!("Reading ACRules at path: {}", hex::encode(acrules_path));
        let mut acrules = File::new();
        acrules.select(terminal, self.channel_id, acrules_path)?;

        let mut rule_data_blocks = Vec::new();

        if acrules.structure == FileStructure::LinearFixed {
            info!("ACRules is Linear Fixed with {} records", acrules.nb_records);
            for i in 1..=acrules.nb_records {
                let record = acrules.read_record(terminal, self.channel_id, i)?;
                if !record.is_empty() && record[0] != EF_PADDING_BYTE {
                    rule_data_blocks.push(record);
                }
            }
        } else {
            info!("ACRules is Transparent with size {}", acrules.size);
            let blob = acrules.read_binary(terminal, self.channel_id, 0, acrules.size)?;
            info!("ACRules Blob ({} bytes): {}", blob.len(), hex::encode(&blob));
            let mut current = blob.as_slice();
            while let Some((tlv, remaining)) = asn1::decode(current) {
                info!("Decoded ACRules Tag: {:02X}, len: {}", tlv.tag, tlv.value.len());
                if tlv.tag == Tag::Sequence.octet() {
                    // Re-encode the rule entry to match the record format the parser expects
                    let mut entry = vec![tlv.tag];
                    let len = der::Length::try_from(tlv.value.len()).map_err(|_| {
                        create_exception_status(ILLEGAL_STATE, "Invalid payload length")
                    })?;
                    let encoded_len = len.to_der().map_err(|_| {
                        create_exception_status(ILLEGAL_STATE, "Failed to encode length")
                    })?;
                    entry.extend_from_slice(&encoded_len);
                    entry.extend_from_slice(tlv.value);
                    rule_data_blocks.push(entry);
                }
                current = remaining;
            }
        }

        for record in rule_data_blocks {
            // NOTE: Localized tag-scanning is used here instead of strict derived DER schemas
            // to maximize fault-tolerance with non-canonical legacy SIM cards in the field.
            // Some card applets write AID references in non-standard sequence layouts or padding,
            // which strict `libder` schemas would reject.
            // Find AID: Search for Tag 0x4F, 0xC0, 0xA0, or any octet string 5-16 bytes long
            let aid = if let Some(tlv_match) = asn1::find_tag(&record, TAG_AID_REF) {
                tlv_match.value.to_vec()
            } else if let Some(tlv_match) = asn1::find_tag(&record, TAG_AID_REF_C0) {
                tlv_match.value.to_vec()
            } else if let Some(tlv_match) = asn1::find_tag(&record, TAG_CONTEXT_CONSTRUCTED_0) {
                asn1::find_tag(tlv_match.value, Tag::OctetString.octet())
                    .map(|t| t.value.to_vec())
                    .unwrap_or_default()
            } else {
                asn1::find_tags(&record, Tag::OctetString.octet())
                    .into_iter()
                    .find(|t| t.value.len() >= MIN_AID_LEN && t.value.len() <= MAX_AID_LEN)
                    .map(|t| t.value.to_vec())
                    .unwrap_or_default()
            };

            // Find Path: Search for Tag 0xA1, 0x30, or any 2-byte path
            let conditions_path =
                if let Some(acc_tlv) = asn1::find_tag(&record, TAG_CONTEXT_CONSTRUCTED_1) {
                    asn1::find_tag(acc_tlv.value, Tag::OctetString.octet()).map(|t| t.value)
                } else {
                    asn1::find_tags(&record, Tag::OctetString.octet())
                        .into_iter()
                        .find(|t| t.value.len() == FILE_ID_LEN)
                        .map(|t| t.value)
                };

            if let Some(path_bytes) = conditions_path {
                info!(
                    "Stage 4: Read and Compile ACConditions Rules ({}) for AID: {}",
                    hex::encode(path_bytes),
                    hex::encode(&aid)
                );
                let mut acc = File::new();
                if let Err(e) = acc.select(terminal, self.channel_id, path_bytes) {
                    error!("Failed to select ACConditions {}: {:?}", hex::encode(path_bytes), e);
                    continue;
                }
                if acc.size == 0 {
                    continue;
                }
                let acc_data = acc.read_binary(terminal, self.channel_id, 0, acc.size)?;
                info!(
                    "ACConditions Data for {}: {}",
                    hex::encode(path_bytes),
                    hex::encode(&acc_data)
                );

                let mut current_acc = acc_data.as_slice();
                while let Some((rule_tlv, remaining_acc)) = asn1::decode(current_acc) {
                    if rule_tlv.tag == Tag::Sequence.octet() {
                        // NOTE: Localized scanning is used to locate the certificate hash instead of
                        // strict DER schema mapping. Real-world card vendors frequently format cert hashes
                        // with non-canonical length encodings (e.g. long-form multi-byte lengths), which
                        // strict schema validation would fail on, locking out the SIM card.
                        // Deep search for the certificate hash (20-byte SHA-1 or 32-byte SHA-256) and APDU rules
                        let hash_match = asn1::find_tags(rule_tlv.value, Tag::OctetString.octet())
                            .into_iter()
                            .find(|t| {
                                t.value.len() == crate::ara::SHA1_OR_UUID_LEN
                                    || t.value.len() == crate::ara::SHA256_LEN
                            });

                        let mut apdu_bytes = &[][..];
                        let mut nfc_bytes = &[][..];

                        // Search for outer AccessRules container (Tag 0xA0)
                        if let Some(rules_container) =
                            asn1::find_tag(rule_tlv.value, TAG_CONTEXT_CONSTRUCTED_0)
                        {
                            // Inside the container, find apduAccessRule (Tag 0xA0)
                            if let Some(apdu_match) =
                                asn1::find_tag(rules_container.value, TAG_CONTEXT_CONSTRUCTED_0)
                            {
                                apdu_bytes = apdu_match.value;
                            }
                            // Inside the container, find nfcAccessRule (Tag 0xA1)
                            if let Some(nfc_match) =
                                asn1::find_tag(rules_container.value, TAG_CONTEXT_CONSTRUCTED_1)
                            {
                                nfc_bytes = nfc_match.value;
                            }
                        }

                        // AID is already known from the index. Rules are valid even without a hash (wildcard).
                        let hash_bytes = hash_match.map(|tlv| tlv.value.to_vec());

                        match crate::ara::Rule::new_arf_rule(
                            aid.clone(),
                            hash_bytes,
                            apdu_bytes,
                            nfc_bytes,
                        ) {
                            Ok(rule) => {
                                all_rules.push(rule);
                            }
                            Err(e) => error!("Failed to assemble ARF rule: {:?}", e),
                        }
                    }
                    current_acc = remaining_acc;
                }

                info!("Current rule count after {}: {}", hex::encode(path_bytes), all_rules.len());
            }
        }
        Ok((all_rules, refresh_tag))
    }
}

/// Standard APDU (Application Protocol Data Unit) Command encoder
struct ApduCommand {
    cla: u8,
    ins: u8,
    p1: u8,
    p2: u8,
    data: Option<Vec<u8>>,
    le: Option<u8>,
}

impl ApduCommand {
    /// Encodes the APDU command parameters into a raw byte vector.
    fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = vec![self.cla, self.ins, self.p1, self.p2];
        if let Some(ref data) = self.data {
            bytes.push(data.len() as u8);
            bytes.extend_from_slice(data);
        }
        if let Some(le) = self.le {
            bytes.push(le);
        }
        bytes
    }

    /// Builder for SELECT FILE by ID (ISO 7816-4)
    fn select_file(file_id: u16) -> Self {
        let fid_bytes = file_id.to_be_bytes();
        Self {
            cla: 0x00,
            ins: 0xA4,
            p1: 0x00,
            p2: 0x04, // Select by File ID
            data: Some(fid_bytes.to_vec()),
            le: None,
        }
    }

    /// Builder for READ BINARY (ISO 7816-4)
    fn read_binary(offset: usize, length: usize) -> Self {
        Self {
            cla: 0x00,
            ins: 0xB0,
            p1: (offset >> 8) as u8,
            p2: (offset & 0xFF) as u8,
            data: None,
            le: Some(length as u8),
        }
    }

    /// Builder for READ RECORD (ISO 7816-4)
    fn read_record(record_id: usize, record_size: usize) -> Self {
        Self {
            cla: 0x00,
            ins: 0xB2,
            p1: record_id as u8,
            p2: 0x04, // Absolute record addressing mode
            data: None,
            le: Some(record_size as u8),
        }
    }
}
