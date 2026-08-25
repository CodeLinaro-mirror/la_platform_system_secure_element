// Copyright 2025, The Android Open Source Project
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

//! [`Reader`] provides access to an underlying [`Terminal`], with session management and access
//! control enforcement.

use crate::{
    access_enforcer::{AccessEnforcer, is_isd_r},
    ara::{ApduAccessRule, ApduHeader, DeviceAppId},
    stats_client::{log_se_omapi_reported, SE_OP_OPEN_CHANNEL},
    system_services::{SystemServices, WaitForReader},
    terminal::{Apdu, ChannelId, HalWorker, SendSelectOnClose, Terminal},
    utils::{binder_exception, ServiceSpecificException::IoError},
};
use android_hardware_secure_element::aidl::android::hardware::secure_element::ISecureElementCallback::{
    BnSecureElementCallback, ISecureElementCallback,
};
use android_hardware_secure_element::aidl::android::hardware::secure_element::LogicalChannelResponse::LogicalChannelResponse;
use binder::{
    BinderFeatures, DeathRecipient,
    ExceptionCode::{ILLEGAL_STATE, SECURITY, SERVICE_SPECIFIC},
    IBinder, Result, Status, Strong,
};
use log::{debug, error, info, trace, warn};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
};

#[cfg(test)]
mod test;

/// [`AccessPolicy`] describes the access for a particular caller to a particular applet.
#[derive(Clone, Debug, PartialEq)]
pub enum AccessPolicy {
    /// [`AccessPolicy::Normal`] access is defined by ARA rules, and may include restrictions on
    /// the set of allowed APDUs, as indicated by the contained [`ApduAccessRule`].
    Normal(ApduAccessRule),
    /// [`AccessPolicy::PrivilegedCaller`] access is for clients with the
    /// "SECURE_ELEMENT_PRIVILEGED_OPERATION" permission.  They can access all applets and reset
    /// the SE.
    PrivilegedCaller,
    /// [`AccessPolicy::CarrierPrivileged`] access is for clients that are carrier privileged
    /// on the SIM card.
    CarrierPrivileged,
    /// [`AccessPolicy::AccessDenied`] is when access is denied.
    AccessDenied,
}

impl AccessPolicy {
    /// Returns true iff the caller is allowed to send APDUs with the specified header.
    pub fn allow_apdu(&self, apdu_header: &ApduHeader) -> bool {
        match self {
            AccessPolicy::Normal(apdu_access_rule) => apdu_access_rule.allow_apdu(apdu_header),
            AccessPolicy::PrivilegedCaller => true,
            AccessPolicy::CarrierPrivileged => true,
            AccessPolicy::AccessDenied => false,
        }
    }

    /// Returns true iff the caller has access to all applets and to reset the SE.
    pub fn privileged_caller(&self) -> bool {
        matches!(self, AccessPolicy::PrivilegedCaller)
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct SessionId(pub u64);

/// A non-repeating ID to track a single client's use of a channel.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct ClientChannelId(pub u64);

/// Reader owns and provides access to an underlying SE [`Terminal`], and is responsible for
/// managing client sessions and checking access control rules for applications trying to use the
/// SE.
pub struct Reader {
    terminal: Terminal,
    access_enforcer: AccessEnforcer,
    system_services: Arc<dyn SystemServices>,
    sessions: HashMap<SessionId, Vec<ClientChannelId>>,
    session_id_counter: u64,
    client_channel_id_counter: u64,
    client_channel_id_map: HashMap<ClientChannelId, ChannelId>,
    client_channel_aid_map: HashMap<ClientChannelId, Vec<u8>>,
    _hal_death_recipient: Option<DeathRecipient>,
}

impl std::fmt::Debug for Reader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reader")
            .field("terminal", &self.terminal)
            .field("access_enforcer", &self.access_enforcer)
            .field("sessions", &self.sessions)
            .field("session_id_counter", &self.session_id_counter)
            .field("client_channel_id_counter", &self.client_channel_id_counter)
            .field("client_channel_id_map", &self.client_channel_id_map)
            .field("client_channel_aid_map", &self.client_channel_aid_map)
            .finish()
    }
}

impl Reader {
    pub fn new_arc(
        name: &str,
        wait: WaitForReader,
        system_services: Arc<dyn SystemServices>,
    ) -> Result<Arc<Mutex<Self>>> {
        let se_hal = system_services.get_se_hal(name, wait)?;
        let mut security_profile = system_services.get_security_profile();
        if !name.starts_with("SIM") {
            // ARF is supported only on UICC (SIM) terminals.
            security_profile.use_arf = false;
        }
        let platform_rules = system_services.get_platform_rules(name)?;

        let terminal = Terminal::new(name, se_hal.clone())?;
        let access_enforcer = AccessEnforcer::new(security_profile, platform_rules);

        let reader_arc = Arc::new(Mutex::new(Self {
            terminal,
            access_enforcer,
            system_services,
            sessions: HashMap::new(),
            session_id_counter: 0,
            client_channel_id_counter: 0,
            client_channel_id_map: HashMap::new(),
            client_channel_aid_map: HashMap::new(),
            _hal_death_recipient: None,
        }));

        let reader_arc_clone = reader_arc.clone();
        let name_owned = name.to_owned();
        let mut death_recipient = DeathRecipient::new(move || {
            error!("Secure Element HAL died for {name_owned}, resetting reader state.");
            let mut guard = reader_arc_clone.lock().unwrap();
            guard.terminal.on_hal_died();
            guard.access_enforcer.reset();
            let _ = guard.prepare_close_sessions();
        });
        if let Err(e) = se_hal.as_binder().link_to_death(&mut death_recipient) {
            error!("Failed to link death recipient to SE HAL for {name}: {e}");
        }
        reader_arc.lock().unwrap()._hal_death_recipient = Some(death_recipient);

        // The call to [`ISecureElement::init()`] might invoke the callback synchronously (but
        // usually won't).  As such, the lock on `reader_arc` must not be held for the call, to
        // prevent deadlock/double-lock.
        debug!("Initializing SE {name}");
        let reader_arc_clone = reader_arc.clone();
        let se_callback = SeHalCallback::new_native_binder(move |state: bool, reason: &str| {
            reader_arc_clone.lock().unwrap().on_state_change(state, reason)
        });
        se_hal.init(&se_callback)?;
        debug!("SE {name} initialized, callback established");

        Ok(reader_arc)
    }

    pub fn is_nfc_event_allowed(
        &self,
        aid: Option<&[u8]>,
        package_names: &[String],
        user_id: i32,
    ) -> Result<Vec<bool>> {
        let client_ids =
            self.system_services.get_client_ids_for_packages(package_names, user_id)?;
        self.access_enforcer.is_nfc_event_allowed(aid, &client_ids)
    }

    pub fn is_connected(&self) -> bool {
        self.terminal.is_connected()
    }

    pub fn se_hal(&self) -> HalWorker {
        self.terminal.se_hal()
    }

    pub fn open_session_unlocked(&mut self) -> Result<SessionId> {
        let session_id = SessionId(self.session_id_counter);
        self.sessions.insert(session_id, Vec::new());
        self.session_id_counter = self.session_id_counter.checked_add(1).ok_or_else(|| {
            Status::new_exception_str(
                ILLEGAL_STATE,
                Some("Too many sessions opened; counter overflow"),
            )
        })?;

        trace!("Opened {session_id:?}");
        Ok(session_id)
    }

    pub fn prepare_open_basic(
        &mut self,
        aid: &[u8],
        p2: i8,
    ) -> Result<(AccessPolicy, Option<HalWorker>)> {
        let policy = self.get_access_policy(aid, true)?;
        if policy == AccessPolicy::AccessDenied {
            info!("Access policy is AccessDenied. Aborting channel opening.");
            return Ok((policy, None));
        }
        let se_hal = self.terminal.prepare_open_basic_channel(aid, p2)?;
        Ok((policy, se_hal))
    }

    pub fn execute_open_basic(se_hal: &HalWorker, aid: &[u8], p2: i8) -> Result<Option<Vec<u8>>> {
        crate::terminal::Terminal::execute_open_basic_channel(se_hal, aid, p2)
    }

    pub fn remove_channel(&mut self, id: ChannelId) -> bool {
        self.terminal.remove_channel(id)
    }

    pub fn register_basic_channel_opened(
        &mut self,
        session_id: SessionId,
        aid: &[u8],
        select_response: Vec<u8>,
    ) -> Result<ClientChannelId> {
        if self.is_session_closed(session_id) {
            return binder_exception(ILLEGAL_STATE, &format!("{session_id:?} is closed."));
        }
        let channel_id = self.terminal.register_basic_channel(aid, select_response);
        match self.register_channel_opened(session_id, channel_id, aid) {
            Ok(client_id) => Ok(client_id),
            Err(e) => {
                let _ = self.terminal.remove_channel(channel_id);
                Err(e)
            }
        }
    }

    pub fn register_channel_opened(
        &mut self,
        session_id: SessionId,
        channel_id: ChannelId,
        aid: &[u8],
    ) -> Result<ClientChannelId> {
        let Some(session) = self.sessions.get_mut(&session_id) else {
            return binder_exception(ILLEGAL_STATE, &format!("{session_id:?} is closed."));
        };
        let client_channel_id = ClientChannelId(self.client_channel_id_counter);
        self.client_channel_id_map.insert(client_channel_id, channel_id);
        self.client_channel_aid_map.insert(client_channel_id, aid.to_vec());
        session.push(client_channel_id);
        self.client_channel_id_counter =
            self.client_channel_id_counter.checked_add(1).ok_or_else(|| {
                Status::new_exception_str(
                    ILLEGAL_STATE,
                    Some("Too many channels opened; counter overflow"),
                )
            })?;
        Ok(client_channel_id)
    }

    pub fn prepare_open_logical(
        &mut self,
        aid: &[u8],
        p2: i8,
    ) -> Result<(AccessPolicy, HalWorker)> {
        let policy = self.get_access_policy(aid, false)?;
        if policy == AccessPolicy::AccessDenied {
            info!("Access policy is AccessDenied. Aborting channel opening.");
            return Ok((policy, self.terminal.se_hal()));
        }
        let se_hal = self.terminal.prepare_open_logical_channel(aid, p2)?;
        Ok((policy, se_hal))
    }

    pub fn execute_open_logical(
        se_hal: &HalWorker,
        aid: &[u8],
        p2: i8,
    ) -> Result<Option<LogicalChannelResponse>> {
        crate::terminal::Terminal::execute_open_logical_channel(se_hal, aid, p2)
    }

    pub fn register_logical_channel_opened(
        &mut self,
        session_id: SessionId,
        aid: &[u8],
        response: LogicalChannelResponse,
    ) -> Result<ClientChannelId> {
        if self.is_session_closed(session_id) {
            return binder_exception(ILLEGAL_STATE, &format!("{session_id:?} is closed."));
        }
        let channel_id = self.terminal.register_logical_channel(response);
        match self.register_channel_opened(session_id, channel_id, aid) {
            Ok(client_id) => Ok(client_id),
            Err(e) => {
                let _ = self.terminal.remove_channel(channel_id);
                Err(e)
            }
        }
    }

    /// Get the response returned by the SELECT command sent when the specified channel was
    /// opened, if any.
    pub fn select_response(&self, client_channel_id: ClientChannelId) -> Option<&[u8]> {
        self.client_channel_id_map
            .get(&client_channel_id)
            .and_then(|channel_id| self.terminal.select_response(*channel_id))
    }

    /// Validate channel access and prepare the APDU packet for transmission.
    ///
    /// Returns the underlying HAL binder interface and secure `Apdu` object so the caller
    /// can perform the IPC transmission across Binder without holding the `Reader` lock.
    pub fn prepare_transmit(
        &mut self,
        client_channel_id: ClientChannelId,
        apdu: &[u8],
        privileged_caller: bool,
    ) -> Result<(HalWorker, Apdu)> {
        let channel_id = self.client_channel_id_map.get(&client_channel_id);
        let Some(channel_id) = channel_id else {
            return binder_exception(ILLEGAL_STATE, &format!("{client_channel_id:?} is closed."));
        };
        let (se_hal, apdu_obj) =
            self.terminal.prepare_apdu(*channel_id, apdu, privileged_caller)?;
        Ok((se_hal, apdu_obj))
    }

    /// Select the next applet with the same AID on the specified channel.
    pub fn prepare_select_next(
        &mut self,
        client_channel_id: ClientChannelId,
    ) -> Result<Option<(ChannelId, Vec<u8>, HalWorker)>> {
        let Some(channel_id) = self.client_channel_id_map.get(&client_channel_id) else {
            return binder_exception(ILLEGAL_STATE, &format!("{client_channel_id:?} is closed."));
        };
        let aid = self.client_channel_aid_map.get(&client_channel_id).ok_or_else(|| {
            Status::new_exception_str(ILLEGAL_STATE, Some("AID not found for channel"))
        })?;
        Ok(Some((*channel_id, aid.clone(), self.terminal.se_hal())))
    }

    pub fn execute_select_next(
        se_hal: &HalWorker,
        channel_id: ChannelId,
        aid: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        crate::terminal::Terminal::execute_select_next(se_hal, channel_id, aid)
    }

    pub fn register_select_next_response(
        &mut self,
        channel_id: ChannelId,
        select_response: Vec<u8>,
    ) {
        self.terminal.register_select_next_response(channel_id, select_response);
    }

    /// Close the specified channel, first selecting the default applet if the channel is
    /// [`ChannelId::BASIC`] and `send_select` is `true`.
    pub fn close_channel(
        &mut self,
        client_channel_id: ClientChannelId,
        send_select: SendSelectOnClose,
    ) -> Result<()> {
        self.sessions.iter_mut().for_each(|(_, client_channel_ids)| {
            client_channel_ids.retain(|id| *id != client_channel_id)
        });
        self.client_channel_aid_map.remove(&client_channel_id);
        if let Some(channel_id) = self.client_channel_id_map.remove(&client_channel_id) {
            self.terminal.close_channel(channel_id, send_select)
        } else {
            Ok(())
        }
    }

    /// Close all open channels on the specified session.  If the [`ChannelId::BASIC`] channel is

    /// Close the specified session, and implicitly close all of the open channels on that
    /// session, first selecting the default applet if the channel is [`ChannelId::BASIC`] and
    /// `send_select` is `true`.
    pub fn take_channel_ids_for_close(
        &mut self,
        client_channel_ids: Vec<ClientChannelId>,
    ) -> Vec<ChannelId> {
        let mut channel_ids = client_channel_ids
            .iter()
            .filter_map(|client_channel_id| {
                self.client_channel_aid_map.remove(client_channel_id);
                self.client_channel_id_map.remove(client_channel_id)
            })
            .collect::<Vec<ChannelId>>();
        channel_ids.sort();
        for id in &channel_ids {
            let _ = self.terminal.remove_channel(*id);
        }
        channel_ids
    }

    pub fn prepare_close_channel(
        &mut self,
        client_channel_id: ClientChannelId,
    ) -> (Option<ChannelId>, HalWorker, bool) {
        let channel_id = if self.client_channel_id_map.contains_key(&client_channel_id) {
            self.take_channel_ids_for_close(vec![client_channel_id]).pop()
        } else {
            None
        };
        (channel_id, self.terminal.se_hal(), self.terminal.is_connected())
    }

    pub fn prepare_close_session(&mut self, id: SessionId) -> (Vec<ChannelId>, HalWorker, bool) {
        let channel_ids = if let Some(client_channel_ids) = self.sessions.remove(&id) {
            self.take_channel_ids_for_close(client_channel_ids)
        } else {
            Vec::new()
        };
        (channel_ids, self.terminal.se_hal(), self.terminal.is_connected())
    }

    pub fn prepare_close_session_channels(
        &mut self,
        id: SessionId,
    ) -> (Vec<ChannelId>, HalWorker, bool) {
        let mut tmp = Vec::new();
        let channel_ids = if let Some(client_channel_ids) = self.sessions.get_mut(&id) {
            std::mem::swap(client_channel_ids, &mut tmp);
            self.take_channel_ids_for_close(tmp)
        } else {
            Vec::new()
        };
        (channel_ids, self.terminal.se_hal(), self.terminal.is_connected())
    }

    /// Removes the specified target sessions from the reader and collects all their allocated
    /// channels for closure.
    pub fn prepare_close_sessions_for(
        &mut self,
        target_sessions: &HashSet<SessionId>,
    ) -> (Vec<ChannelId>, HalWorker, bool) {
        let mut target_client_ids = Vec::new();
        for session_id in target_sessions {
            if let Some(mut cids) = self.sessions.remove(session_id) {
                target_client_ids.append(&mut cids);
            }
        }
        let channel_ids = self.take_channel_ids_for_close(target_client_ids);
        (channel_ids, self.terminal.se_hal(), self.terminal.is_connected())
    }

    pub fn prepare_close_sessions(&mut self) -> (Vec<ChannelId>, HalWorker, bool) {
        let mut all_client_ids = Vec::new();
        for (_, mut cids) in self.sessions.drain() {
            all_client_ids.append(&mut cids);
        }
        let channel_ids = self.take_channel_ids_for_close(all_client_ids);
        (channel_ids, self.terminal.se_hal(), self.terminal.is_connected())
    }

    pub fn close_sessions(&mut self, send_select: SendSelectOnClose) {
        self.terminal.close_channels(send_select);
        self.client_channel_id_map.clear();
        self.client_channel_aid_map.clear();
        self.sessions.drain().for_each(|(id, _)| trace!("Closed {id:?}"));
    }

    /// Return true iff the specified channel is closed.
    pub fn is_channel_closed(&mut self, client_channel_id: ClientChannelId) -> bool {
        !self.client_channel_id_map.contains_key(&client_channel_id)
    }

    /// Returns true iff the specified session has been closed.
    pub fn is_session_closed(&self, session_id: SessionId) -> bool {
        !self.sessions.contains_key(&session_id)
    }

    /// Returns true iff the specified channel is the basic channel.
    pub fn is_basic_channel(&self, client_channel_id: ClientChannelId) -> bool {
        self.client_channel_id_map
            .get(&client_channel_id)
            .is_some_and(|channel_id| channel_id.is_basic())
    }

    /// Prepare to reset (reboot, essentially) the SE.
    pub fn prepare_reset(&mut self) -> Result<HalWorker> {
        if !self.system_services.is_caller_privileged()? {
            return binder_exception(SECURITY, "Caller is not authorized to reset SE");
        }
        Ok(self.terminal.se_hal())
    }

    fn on_state_change(&mut self, connected: bool, debug_reason: &str) {
        info!("on_state_change: connected: {connected} reason: {debug_reason}");

        self.terminal.set_connected(connected);

        // The Java OMAPI service starts the process of initializing the access enforcer when
        // onStateChange() occurs, reading rules from the ARA applet.  We instead defer reading of
        // rules to the first app that tries to talk to the SE which isn't authorized by platform
        // rules.  This is because the first apps that try to use the SE are probably authorized
        // by platform rules and there's no reason to make them wait while SE rules are read.
        //
        // Note that the Java service doesn't even start running until the first app tries to use
        // it, meaning the first such app always has to wait for rules to be read so this
        // difference in strategy won't impose any surprising latency on existing clients.

        info!("Reader {} state change, resetting ACE", self.terminal.name());
        self.access_enforcer.reset();
    }

    fn get_access_policy(&mut self, aid: &[u8], is_basic_channel: bool) -> Result<AccessPolicy> {
        let client_id = self.system_services.get_client_id()?;
        log_se_omapi_reported(
            SE_OP_OPEN_CHANNEL,
            self.terminal.name(),
            &client_id.to_metrics_identity(),
        );
        let is_privileged = self.system_services.is_caller_privileged()?;
        info!(
            "get_access_policy: terminal={}, is_basic_channel={}, is_privileged={}, aid={}",
            self.terminal.name(),
            is_basic_channel,
            is_privileged,
            hex::encode(aid)
        );
        if is_privileged {
            info!("Privileged bypass triggered for caller. Granting full access.");
            return Ok(AccessPolicy::PrivilegedCaller);
        }

        // UICC restriction: openBasicChannel is generally not allowed unless carrier privileged.
        if is_basic_channel && self.terminal.name().starts_with("SIM") {
            if is_isd_r(aid) {
                info!("Basic channel on UICC ALLOWED for ISD-R AID (eSIM RSP)");
            } else {
                info!("Applying UICC basic channel restriction for {}", self.terminal.name());
                // We need to check if the app has carrier privilege.
                self.update_rules()?;
                let app = DeviceAppId::from(&client_id);
                if !self.access_enforcer.check_carrier_privilege(&app) {
                    warn!(
                        "Basic channel on UICC REJECTED (no carrier privilege) for {}",
                        self.terminal.name()
                    );
                    return Ok(AccessPolicy::AccessDenied);
                }
                info!(
                    "Basic channel on UICC ALLOWED (carrier privileged) for {}",
                    self.terminal.name()
                );
                return Ok(AccessPolicy::CarrierPrivileged);
            }
        }

        // UICC logical channel null AID restriction.
        if !is_basic_channel && aid.is_empty() && self.terminal.name().starts_with("SIM") {
            info!("Logical channel with null/empty AID on UICC is rejected.");
            return Ok(AccessPolicy::AccessDenied);
        }

        // For non-basic channels on SIM, or any channel on other terminals,
        // we still check if the app is carrier privileged to grant full access.
        if self.terminal.name().starts_with("SIM") {
            self.update_rules()?;
            let app = DeviceAppId::from(&client_id);
            if self.access_enforcer.check_carrier_privilege(&app) {
                info!("Granting CarrierPrivileged for {}", self.terminal.name());
                return Ok(AccessPolicy::CarrierPrivileged);
            }
        }

        // Special case:  If we haven't read the applet rules yet but the platform rules allow
        // the access, use that result without waiting to read ARA rules.
        if !self.access_enforcer.have_applet_rules() {
            trace!("No applet rules, checking platform rules.");
            if let Ok(apdu_policy) = self.access_enforcer.get_policy(aid, &client_id) {
                trace!("Platform rules allowed");
                return Ok(AccessPolicy::Normal(apdu_policy.clone()));
            }
            trace!("Platform rules didn't allow");
        }

        // Normal case: Update the rule cache before retrieving policy.
        self.update_rules()?;
        Ok(AccessPolicy::Normal(self.access_enforcer.get_policy(aid, &client_id)?))
    }

    /// Update the rule cache.    In most cases this is relatively quick, requiring one APDU
    /// exchange to check that the refresh tag has not changed.  If the rules have changed, it
    /// will take longer.
    pub(crate) fn update_rules(&mut self) -> Result<()> {
        let Self { terminal, access_enforcer, .. } = self;
        access_enforcer.update_rule_cache(terminal)?;
        Ok(())
    }

    pub(crate) fn rules_read(&self) -> bool {
        self.access_enforcer.rules_read()
    }

    #[cfg(test)]
    pub fn get_open_sessions(&self) -> HashMap<SessionId, Vec<ClientChannelId>> {
        self.sessions.clone()
    }

    pub fn is_ioerror(&self, err: &Status) -> bool {
        err.exception_code() == SERVICE_SPECIFIC && err.service_specific_error() == IoError as i32
    }

    pub fn handle_ioerror(reader: &Arc<Mutex<Reader>>, err: &Status) {
        let close_info = {
            let mut guard = reader.lock().unwrap();
            if guard.is_ioerror(err) {
                error!("Got IOERROR from SE, closing all sessions.");
                Some(guard.prepare_close_sessions())
            } else {
                None
            }
        };
        if let Some((channel_ids, se_hal, is_connected)) = close_info {
            if is_connected {
                for id in channel_ids.into_iter().rev() {
                    crate::terminal::Terminal::execute_close_channel(&se_hal, id, false);
                }
            }
        }
    }

    /// Dump the state of the reader.
    pub fn dump(&self, writer: &mut dyn std::io::Write) -> std::io::Result<()> {
        writeln!(writer, "SECURE ELEMENT SERVICE TERMINAL: {}", self.terminal.name())?;
        self.terminal.dump(writer)?;
        writeln!(writer, "Active Client Sessions:")?;
        let mut sorted_sessions: Vec<&SessionId> = self.sessions.keys().collect();
        sorted_sessions.sort_by_key(|id| id.0);
        for session_id in sorted_sessions {
            if let Some(client_channel_ids) = self.sessions.get(session_id) {
                for client_channel_id in client_channel_ids {
                    if let Some(channel_id) = self.client_channel_id_map.get(client_channel_id) {
                        writeln!(
                            writer,
                            "  - Session {:?}, ClientChannel {:?}, HAL Channel {:?}",
                            session_id, client_channel_id, channel_id
                        )?;
                    }
                }
            }
        }
        writeln!(writer)?;
        if self.terminal.is_connected() {
            self.access_enforcer.dump(writer)?;
        }
        Ok(())
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        trace!("Reader dropped, closing sessions");
        self.close_sessions(SendSelectOnClose(false));
    }
}

#[derive(Debug)]
struct SeHalCallback<F>
where
    F: Fn(bool, &str) + Send + Sync + 'static,
{
    callback: F,
}

impl<F> SeHalCallback<F>
where
    F: Fn(bool, &str) + Send + Sync + 'static,
{
    fn new_native_binder(callback: F) -> Strong<dyn ISecureElementCallback> {
        BnSecureElementCallback::new_binder(SeHalCallback { callback }, BinderFeatures::default())
    }
}

impl<F> binder::Interface for SeHalCallback<F> where F: Fn(bool, &str) + Send + Sync + 'static {}

impl<F> ISecureElementCallback for SeHalCallback<F>
where
    F: Fn(bool, &str) + Send + Sync + 'static,
{
    fn onStateChange(&self, connected: bool, debug_reason: &str) -> Result<()> {
        (self.callback)(connected, debug_reason);
        Ok(())
    }
}
