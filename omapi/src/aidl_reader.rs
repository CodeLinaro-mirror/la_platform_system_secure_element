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

//! This module implements the [`ISecureElementReader`] binder interface, implemented in the
//! [`AidlReader`] type which serves only as wrapper around a [`Reader`].
//!
//! [`Reader`] is the component that provides access to the SE and implements the access control
//! logic to determine which Android apps are allowed to communicate with which SE applets.  The
//! [`AidlSession`] and [`AidlChannel`] objects implement [`ISecureElementSession`] and
//! [`ISecureElementChannel`], respectively, using a [`Reader`] through the threadsafe
//! [`Arc<Mutex<Reader>`] they hold.

use crate::{
    aidl_session::AidlSession,
    reader::{Reader, SessionId},
    utils::TraceResultExt,
    utils::{ServiceSpecificException::SecureElementNotPresent, service_specific_exception},
};
use android_se_omapi::aidl::android::se::omapi::{
    ISecureElementReader::{BnSecureElementReader, ISecureElementReader},
    ISecureElementSession::ISecureElementSession,
};
use binder::{BinderFeatures, Result, Strong, ThreadState};
use log::trace;
use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
};

pub struct AidlReader {
    reader: Arc<Mutex<Reader>>,
    my_sessions: Mutex<HashSet<SessionId>>,
}

impl AidlReader {
    pub fn new_native_binder(reader: Arc<Mutex<Reader>>) -> Strong<dyn ISecureElementReader> {
        BnSecureElementReader::new_binder(
            AidlReader { reader, my_sessions: Mutex::new(HashSet::new()) },
            BinderFeatures::default(),
        )
    }

    fn trace_caller(&self, method: &str) {
        trace!(
            "ISecureElementReader::{} called by {}:{}",
            method,
            ThreadState::get_calling_uid(),
            ThreadState::get_calling_pid(),
        );
    }
}

impl binder::Interface for AidlReader {}

impl ISecureElementReader for AidlReader {
    fn isSecureElementPresent(&self) -> Result<bool> {
        self.trace_caller("isSecureElementPresent");
        let se_hal = {
            let guard = self.reader.lock().unwrap();
            guard.se_hal()
        };
        se_hal.isCardPresent().trace("isSecureElementPresent")
    }

    fn openSession(&self) -> Result<Strong<dyn ISecureElementSession>> {
        self.trace_caller("openSession");
        let se_hal = {
            let guard = self.reader.lock().unwrap();
            guard.se_hal()
        };
        if !se_hal.isCardPresent()? {
            return service_specific_exception(
                SecureElementNotPresent,
                "Secure Element is not present.",
            );
        }
        let session_id = {
            let mut guard = self.reader.lock().unwrap();
            guard.open_session_unlocked()?
        };
        self.my_sessions.lock().unwrap().insert(session_id);
        Ok(AidlSession::new_native_binder(self.reader.clone(), session_id))
    }

    fn closeSessions(&self) -> Result<()> {
        self.trace_caller("closeSessions");
        let my_sids = std::mem::take(&mut *self.my_sessions.lock().unwrap());
        let (channel_ids, se_hal, is_connected) = {
            let mut guard = self.reader.lock().unwrap();
            guard.prepare_close_sessions_for(&my_sids)
        };
        if is_connected {
            for id in channel_ids.into_iter().rev() {
                crate::terminal::Terminal::execute_close_channel(&se_hal, id, true);
            }
        }
        Ok(())
    }

    fn reset(&self) -> Result<bool> {
        self.trace_caller("reset");
        let se_hal = {
            let mut guard = self.reader.lock().unwrap();
            guard.prepare_reset()?
        };
        let res = match se_hal.reset() {
            Err(e) => {
                log::error!("Got error {e} resetting SE.");
                false
            }
            _ => true,
        };
        Ok(res).trace("reset")
    }
}
