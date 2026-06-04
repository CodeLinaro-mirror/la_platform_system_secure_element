// Copyright 2024, The Android Open Source Project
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

//! This module defines the [`AccessEnforcer`] type, which implements a GlobalPlatform
//! AcesssControlEnforcer (ACE). It is responsible for enforcing applet access control,
//! restricting which device apps can communicate with which applets.
//!
//! The [`AccessEnforcer`] must communicate with the SE for which it enforces access, to retrieve
//! access rules.  For it to do that, the caller must provide a reference to a [`Terminal`].

use crate::{
    ara::{
        ApduAccessRule, AppletId, DeviceAppId, Rule, RuleSet, build_rules_from_ara_m_tlv,
        tlv::{self, Parseable, Tag},
    },
    system_services::{ClientId, SeSecurityProfile},
    terminal::{ApduResponse, ChannelId, SendSelectOnClose, Terminal},
    utils::{ServiceSpecificException, TraceResultExt, binder_exception, create_exception_status},
};

use binder::{
    ExceptionCode::{ILLEGAL_ARGUMENT, ILLEGAL_STATE, SECURITY, SERVICE_SPECIFIC},
    Result,
};
use log::{debug, error, info, trace};

#[cfg(test)]
mod test;

/// [`CONFIGURABLE_LE`] is the Le value to use in GET_ALL, GET_NEXT and GET_REFRESH_TAG commands.
/// It's available to be customized by OEMs if their device or modem has problems with Le = 0x00.
pub(crate) const CONFIGURABLE_LE: u8 = 0x00;

/// AID of ARA-M applet.
pub const ARA_M_AID: &[u8] = &[0xA0, 0x00, 0x00, 0x01, 0x51, 0x41, 0x43, 0x4C, 0x00];

/// AID of ISD-R applet.
pub const ISD_R_AID: &[u8] = &[
    0xA0, 0x00, 0x00, 0x05, 0x59, 0x10, 0x10, 0xFF, 0xFF, 0xFF, 0xFF, 0x89, 0x00, 0x00, 0x01, 0x00,
];

pub(crate) fn is_isd_r(aid: &[u8]) -> bool {
    aid == ISD_R_AID
}

// APDU to get the ARA refresh tag.
pub const GET_REFRESH_TAG_APDU: &[u8] = &[0x80, 0xCA, 0xDF, 0x20, CONFIGURABLE_LE];

// APDU to get the ARA rule data.
pub const GET_ALL_APDU: &[u8] = &[0x80, 0xCA, 0xFF, 0x40, CONFIGURABLE_LE];

// APDU to get the next chunk of ARA rule data, in the event the data was too large to be returned
// in the response to the [`GET_ALL`] APDU.
pub const GET_NEXT_APDU: &[u8] = &[0x80, 0xCA, 0xFF, 0x60, CONFIGURABLE_LE];

#[derive(Clone, Copy, Debug)]
enum RuleType {
    AraM,
}

impl RuleType {
    fn aid(&self) -> &'static [u8] {
        match self {
            RuleType::AraM => ARA_M_AID,
        }
    }

    fn build_rules(&self, tlv: tlv::Object) -> Result<Vec<Rule>> {
        match self {
            RuleType::AraM => build_rules_from_ara_m_tlv(tlv),
        }
        .map_err(|e| {
            create_exception_status(
                ILLEGAL_ARGUMENT,
                &format!("Error validating {self:?} rules {e:?}"),
            )
        })
    }
}

#[derive(Clone, Debug)]
struct RuleCache {
    rule_type: RuleType,
    refresh_tag: Option<RefreshTagDo>,
    rules: Vec<Rule>,
}

impl RuleCache {
    fn new(rule_type: RuleType) -> Self {
        RuleCache { rule_type, rules: Vec::new(), refresh_tag: None }
    }

    fn dump(&self, writer: &mut dyn std::io::Write, label: &str) -> std::io::Result<()> {
        writeln!(writer, " {label} Cache:")?;
        write!(writer, "  Current refresh tag is: ")?;
        match &self.refresh_tag {
            Some(tag) => {
                for b in tag.0 {
                    write!(writer, "{:02X}:", b)?;
                }
                writeln!(writer)?;
            }
            None => writeln!(writer, "<null>")?,
        }
        Ok(())
    }

    /// Update cache, reading rules from the SE if the refresh tag has changed.
    fn update(&mut self, terminal: &mut Terminal) -> Result<()> {
        let channel_id = match terminal.open_logical_channel(self.rule_type.aid(), 0x00) {
            Ok(Some(channel_id)) => channel_id,
            Ok(None) => {
                error!("Unable to open SE channel to get {:?} rules.", self.rule_type);
                self.reset();
                return Ok(());
            }
            Err(e)
                if e.exception_code() == SERVICE_SPECIFIC
                    && e.service_specific_error()
                        == ServiceSpecificException::NoSuchElement as i32 =>
            {
                info!("No {:?} applet found.", self.rule_type);
                self.reset();
                return Ok(());
            }
            Err(e) => {
                error!("Unable to open SE channel to get {:?} rules: {e}.", self.rule_type);
                self.reset();
                return Err(e);
            }
        };

        trace!("Opened {channel_id}");
        let result = self.update_in_channel(terminal, channel_id);
        let _ = terminal.close_channel(channel_id, SendSelectOnClose(false));
        result
    }

    fn update_in_channel(&mut self, terminal: &mut Terminal, channel_id: ChannelId) -> Result<()> {
        let se_refresh_tag = read_refresh_tag(terminal, channel_id).trace("Refresh tag").ok();

        if self.refresh_tag.is_some() && se_refresh_tag == self.refresh_tag {
            info!("Refresh tag {se_refresh_tag:?} unchanged. Using cached access rules.");
            return Ok(());
        }

        if se_refresh_tag.is_none() {
            error!("Refresh tag could not be retrieved.")
        } else {
            info!("Refresh tag {:?} changed to {:?}.", self.refresh_tag, se_refresh_tag);
        }

        match read_rule_data(terminal, channel_id, self.rule_type) {
            Ok(rules) => {
                self.rules = rules;
                self.refresh_tag = se_refresh_tag;
                Ok(())
            }
            Err(e) => {
                error!("Error reading ARA rule data: {e}");
                self.reset();
                Err(e)
            }
        }
    }

    /// Reset the cache.
    fn reset(&mut self) {
        self.rules.clear();
        self.refresh_tag = None;
    }
}

#[derive(Clone, Debug)]
pub struct AccessEnforcer {
    rules: RuleSet,
    ara_m_cache: RuleCache,
    arf_rules: Vec<Rule>,
    arf_refresh_tag: Option<RefreshTagDo>,
    platform_rules: Vec<Rule>,
    security_profile: SeSecurityProfile,
    rules_read: bool,
}

impl AccessEnforcer {
    pub fn new(security_profile: SeSecurityProfile, platform_rules: Vec<Rule>) -> Self {
        AccessEnforcer {
            rules: RuleSet::new(platform_rules.iter().cloned()),
            ara_m_cache: RuleCache::new(RuleType::AraM),
            arf_rules: Vec::new(),
            arf_refresh_tag: None,
            platform_rules,
            security_profile,
            rules_read: false,
        }
    }

    /// Update the cached rules if necessary.  Returns [`Err`] if there was a problem
    /// communicating with the SE.
    ///
    /// Note that even if the rules haven't changed, this function is moderately expensive because
    /// it opens two logical channels and sends APDUs to the SE to get the refresh tags.
    ///
    /// Does nothing if the security profile indicates we're not using ARA.
    pub fn update_rule_cache(&mut self, terminal: &mut Terminal) -> Result<()> {
        let mut hardware_rules = Vec::new();

        // 1. Attempt rule loading from the primary ARA-M (Access Rule Application - Mobile) applet.
        if self.security_profile.use_ara_applet {
            self.ara_m_cache.update(terminal)?;
            if !self.ara_m_cache.rules.is_empty() {
                info!("ARA-M rules loaded for {}. Stopping hardware discovery.", terminal.name());
                hardware_rules = self.ara_m_cache.rules.clone();
                self.security_profile.use_arf = false;
            } else {
                self.security_profile.use_ara_applet = false;
            }
        }

        // 2. Fall back to loading rules from the SIM filesystem using the ARF (Access Rule File / PKCS#15)
        // directory structure. Symmetrically, this is only attempted for SIM card terminals when the
        // primary ARA-M applet does not contain any rules.
        if hardware_rules.is_empty()
            && self.security_profile.use_arf
            && terminal.name().starts_with("SIM")
        {
            info!("Attempting ARF fallback for {}", terminal.name());
            let mut arf_loaded = false;
            for aid in [crate::arf::PKCS15_AID, crate::arf::GPAC_ARF_AID] {
                match terminal.open_logical_channel(aid, 0x00) {
                    Ok(Some(channel_id)) => {
                        let handler = crate::arf::PKCS15Handler::new(channel_id);
                        if let Ok((rules, tag)) = handler.load_rules(terminal) {
                            if !rules.is_empty() {
                                info!(
                                    "Successfully loaded {} ARF rules using AID {}",
                                    rules.len(),
                                    hex::encode(aid)
                                );
                                self.arf_rules = rules.clone();
                                self.arf_refresh_tag = tag.map(RefreshTagDo);
                                hardware_rules = rules;
                                arf_loaded = true;
                                let _ =
                                    terminal.close_channel(channel_id, SendSelectOnClose(false));
                                break;
                            }
                        }
                        let _ = terminal.close_channel(channel_id, SendSelectOnClose(false));
                    }
                    _ => trace!("ARF AID {} not available", hex::encode(aid)),
                }
            }
            if !arf_loaded {
                self.security_profile.use_arf = false;
            }
        }

        // 3. Compile the final active rule set by merging the single active hardware-retrieved rules
        // source with the local platform-provided XML overrides.
        self.rules = RuleSet::new(
            hardware_rules
                .into_iter()
                .chain(self.platform_rules.iter().cloned())
                .collect::<Vec<_>>(),
        );

        self.rules_read = true;
        Ok(())
    }

    /// Clear the rule cache, removing any rules retrieved from the ARA applets and resetting the
    /// refresh tags to force re-reading.
    pub fn reset(&mut self) {
        self.ara_m_cache.reset();
        self.arf_rules.clear();
        self.arf_refresh_tag = None;
        self.rules = RuleSet::new(self.platform_rules.iter().cloned());
        self.rules_read = false;
    }

    pub(crate) fn rules_read(&self) -> bool {
        self.rules_read
    }

    /// Get APDU access policy for the specified AID, for the current caller.
    pub fn get_policy(&self, aid: &[u8], client_id: &ClientId) -> Result<ApduAccessRule> {
        if self.security_profile.full_access {
            return Ok(ApduAccessRule::Always);
        }

        let app_id = client_id_to_app_id(client_id);
        let applet_id = AppletId::new(aid);

        let policy = self.rules.get_apdu_rule(&app_id, &applet_id);
        if policy == ApduAccessRule::Never {
            debug!("Access denied for AID {} with caller info {client_id}", hex::encode(aid));
            binder_exception(SECURITY, "APDU access disallowed by policy")
        } else {
            Ok(policy.clone())
        }
    }

    /// Check if the specified app has carrier privilege.
    pub fn check_carrier_privilege(&self, app: &DeviceAppId) -> bool {
        self.rules.check_carrier_privilege(app)
    }

    /// Determine if the caller should receive NFC events for the specified [`ClientId`]s.
    pub fn is_nfc_event_allowed(
        &self,
        aid: Option<&[u8]>,
        client_ids: &[ClientId],
    ) -> Result<Vec<bool>> {
        let aid = AppletId::new(aid.unwrap_or_default());
        Ok(client_ids
            .iter()
            .map(|client_id| self.rules.check_nfc(&client_id_to_app_id(client_id), &aid))
            .collect())
    }

    pub fn have_applet_rules(&self) -> bool {
        !self.ara_m_cache.rules.is_empty() || !self.arf_rules.is_empty()
    }

    /// Dump the state of the access enforcer.
    pub fn dump(&self, writer: &mut dyn std::io::Write) -> std::io::Result<()> {
        writeln!(writer, "SecureElement-AccessControlEnforcer:")?;
        writeln!(writer, " mUseArf: {}", self.security_profile.use_arf)?;
        writeln!(writer, " mUseAra: {}", self.security_profile.use_ara_applet)?;
        writeln!(writer, " mFullAccess: {}", self.security_profile.full_access)?;
        writeln!(writer, "\nSecureElement-AccessRuleCache:")?;

        let tag = self.arf_refresh_tag.as_ref().or(self.ara_m_cache.refresh_tag.as_ref());
        write!(writer, "Current refresh tag is: ")?;
        match tag {
            Some(t) => {
                for b in t.0 {
                    write!(writer, "{:02X}:", b)?;
                }
                writeln!(writer)?;
            }
            None => writeln!(writer, "<null>")?,
        }

        self.ara_m_cache.dump(writer, "ARA-M")?;
        writeln!(writer, " ARF rules: {} loaded", self.arf_rules.len())?;
        writeln!(writer, " Platform rules: {} loaded", self.platform_rules.len())?;
        writeln!(writer, " Rules:")?;
        write!(writer, "{}", self.rules)?;
        Ok(())
    }
}

/// Convert a [`ClientId`] provided by the system to the [`DeviceAppId`] format required by the
/// ARA rule engine.
fn client_id_to_app_id(caller_id: &ClientId) -> DeviceAppId {
    match caller_id {
        ClientId::PackageInfo(package_infos) => DeviceAppId::new_apk(
            package_infos.iter().flat_map(|info| info.sha256s.iter().cloned()).collect(),
            package_infos.iter().flat_map(|info| info.sha1s.iter().cloned()).collect(),
            package_infos.iter().map(|info| info.package_name.clone()).collect(),
        ),
        ClientId::Uuids(uuids) => DeviceAppId::new_system_component(uuids.clone()),
    }
}

fn read_refresh_tag(terminal: &Terminal, channel_id: ChannelId) -> Result<RefreshTagDo> {
    debug!("Reading ARA refresh tag.");
    let privileged_caller = false;
    let response = terminal.transmit(channel_id, GET_REFRESH_TAG_APDU, privileged_caller)?;
    check_status(&response, "Reading refresh tag")?;
    RefreshTagDo::from_ber(response.risky_data())
}

fn check_status(response: &ApduResponse, context: &str) -> Result<()> {
    if response.successful() {
        Ok(())
    } else {
        binder_exception(
            ILLEGAL_STATE,
            &format!(
                "{context}: Unsuccessful APDU response: {}",
                hex::encode(response.non_zeroizing_status())
            ),
        )
    }
}

fn read_rule_data(
    terminal: &Terminal,
    channel_id: ChannelId,
    rule_type: RuleType,
) -> Result<Vec<Rule>> {
    info!("Reading ARA rules.");
    let privileged_caller = false;
    let mut response = terminal.transmit(channel_id, GET_ALL_APDU, privileged_caller)?;
    check_status(&response, "GET ALL")?;

    let (hdr, data) = tlv::Header::parse(response.risky_data()).map_err(|_| {
        create_exception_status(ILLEGAL_STATE, "Failed to parse ALL-REF-AR-DO header")
    })?;

    // May not have gotten all of the data in one request.
    let additional_data_needed = hdr.len().saturating_sub(data.len());
    let rule_data_needed = response.data_len() + additional_data_needed;

    while response.data_len() < rule_data_needed {
        trace!("Reading additional data, need {}", rule_data_needed - response.data_len());

        let get_next_response = terminal.transmit(channel_id, GET_NEXT_APDU, privileged_caller)?;
        check_status(&get_next_response, "GET NEXT")?;

        trace!("Read {} additional bytes", get_next_response.data_len());
        response.extend(get_next_response);
    }

    trace!("Got ARA rule data: {}", hex::encode(response.risky_data()));
    let (tlv, unused_data) = tlv::parse(response.risky_data()).map_err(|e| {
        create_exception_status(ILLEGAL_ARGUMENT, &format!("Error parsing ARA rule BER: {e:?}"))
    })?;

    if !unused_data.is_empty() {
        error!("Got {} extra bytes of rule data", unused_data.len());
    }
    trace!("Parsed ARA rule TLV objects: {tlv:#?}");

    rule_type.build_rules(tlv)
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) struct RefreshTagDo([u8; 8]);

impl std::fmt::Debug for RefreshTagDo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RefreshTagDo({})", hex::encode(self.0))
    }
}

impl RefreshTagDo {
    fn from_ber(data: &[u8]) -> Result<Self> {
        let (obj, _) = tlv::parse(data).map_err(|e| {
            create_exception_status(
                ILLEGAL_STATE,
                &format!("Failed to parse RefreshTagDo {}: {e}", hex::encode(data)),
            )
        })?;
        Self::from_tlv(&obj)
    }

    fn from_tlv(tlv_obj: &tlv::Object) -> Result<Self> {
        trace!("RefreshTagDo: {tlv_obj:?}");
        if *tlv_obj.tag() != Tag::ResponseRefreshTagDo {
            return binder_exception(ILLEGAL_STATE, &format!("Got {tlv_obj:?} from GET REFRESH"));
        }

        match tlv_obj.value() {
            tlv::Value::Primitive(data) => (*data)
                .try_into()
                .map(Self)
                .map_err(|_| create_exception_status(ILLEGAL_STATE, "Invalid")),
            _ => binder_exception(
                ILLEGAL_STATE,
                &format!("Invalid content {} in ResponseRefreshTagDo", tlv_obj.value()),
            ),
        }
    }
}

impl From<&ClientId> for DeviceAppId {
    fn from(client_id: &ClientId) -> Self {
        match client_id {
            ClientId::PackageInfo(package_infos) => {
                let mut sha1s = Vec::new();
                let mut sha256s = Vec::new();
                let mut package_names = Vec::new();
                for info in package_infos {
                    sha1s.extend(info.sha1s.iter().cloned());
                    sha256s.extend(info.sha256s.iter().cloned());
                    package_names.push(info.package_name.clone());
                }
                DeviceAppId::new_apk(sha256s, sha1s, package_names)
            }
            ClientId::Uuids(uuids) => DeviceAppId::new_apk(Vec::new(), uuids.to_vec(), Vec::new()),
        }
    }
}
