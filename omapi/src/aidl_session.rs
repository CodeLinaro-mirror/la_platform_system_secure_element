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

//! This module implements the [`ISecureElementSession`] binder interface, delegating all actual
//! work to the contained [`Reader`].

use crate::{
    aidl_channel::AidlChannel,
    reader::{AccessPolicy, Reader, SessionId},
    utils::{TraceResultExt, binder_exception},
};
use android_se_omapi::aidl::android::se::omapi::{
    ISecureElementChannel::ISecureElementChannel,
    ISecureElementListener::ISecureElementListener,
    ISecureElementSession::{BnSecureElementSession, ISecureElementSession},
};
use binder::{BinderFeatures, ExceptionCode::ILLEGAL_STATE, Result, Strong, ThreadState};
use log::trace;
use std::sync::{Arc, Mutex};

#[derive(Debug)]
pub struct AidlSession {
    reader: Arc<Mutex<Reader>>,
    id: SessionId,
}

impl AidlSession {
    pub fn new_native_binder(
        reader: Arc<Mutex<Reader>>,
        id: SessionId,
    ) -> Strong<dyn ISecureElementSession> {
        BnSecureElementSession::new_binder(AidlSession { reader, id }, BinderFeatures::default())
    }

    fn trace_caller(&self, method: &str) {
        trace!(
            "ISecureElementSession::{} called by {}:{}",
            method,
            ThreadState::get_calling_uid(),
            ThreadState::get_calling_pid()
        );
    }
}

impl Drop for AidlSession {
    fn drop(&mut self) {
        if !self.isClosed().unwrap_or(false) {
            let _ = self.close();
        }
    }
}

impl binder::Interface for AidlSession {}

impl ISecureElementSession for AidlSession {
    fn getAtr(&self) -> Result<Option<Vec<u8>>> {
        self.trace_caller("getAtr");
        let (se_hal, is_connected) = {
            let guard = self.reader.lock().unwrap();
            (guard.se_hal(), guard.is_connected())
        };
        if !is_connected {
            return Ok(None);
        }
        let atr = se_hal.getAtr()?;
        let have_atr = !atr.is_empty();
        Ok(have_atr.then_some(atr)).trace("getAtr")
    }

    fn close(&self) -> Result<()> {
        self.trace_caller("close");
        let (channel_ids, se_hal, is_connected) = {
            let mut guard = self.reader.lock().unwrap();
            guard.prepare_close_session(self.id)
        };
        if is_connected {
            for id in channel_ids.into_iter().rev() {
                crate::terminal::Terminal::execute_close_channel(&se_hal, id, true);
            }
        }
        Ok(()).trace("close")
    }

    fn closeChannels(&self) -> Result<()> {
        self.trace_caller("closeChannels");
        let (channel_ids, se_hal, is_connected) = {
            let mut guard = self.reader.lock().unwrap();
            guard.prepare_close_session_channels(self.id)
        };
        if is_connected {
            for id in channel_ids.into_iter().rev() {
                crate::terminal::Terminal::execute_close_channel(&se_hal, id, true);
            }
        }
        Ok(()).trace("closeChannels")
    }

    fn isClosed(&self) -> Result<bool> {
        self.trace_caller("isClosed");
        Ok(self.reader.lock().unwrap().is_session_closed(self.id)).trace("isClosed")
    }

    fn openBasicChannel(
        &self,
        aid: Option<&[u8]>,
        p2: i8,
        listener: &Strong<dyn ISecureElementListener>,
    ) -> Result<Option<Strong<dyn ISecureElementChannel>>> {
        self.trace_caller("openBasicChannel");
        let aid_slice = aid.unwrap_or(&[]);
        let (policy, se_hal) = {
            let mut guard = self.reader.lock().unwrap();
            if guard.is_session_closed(self.id) {
                return binder_exception(ILLEGAL_STATE, "Session is closed.");
            }
            guard.prepare_open_basic(aid_slice, p2)?
        };
        let Some(se_hal) = se_hal else {
            return Ok(None);
        };
        let Some(select_resp) = Reader::execute_open_basic(&se_hal, aid_slice, p2)
            .inspect_err(|e| Reader::handle_ioerror(&self.reader, e))?
        else {
            return Ok(None);
        };
        let res = {
            let mut guard = self.reader.lock().unwrap();
            guard.register_basic_channel_opened(self.id, aid_slice, select_resp)
        };
        let client_channel_id = match res {
            Ok(id) => id,
            Err(e) => {
                log::error!(
                    "Failed to register basic channel in RAM, closing hardware channel on chip."
                );
                {
                    let mut guard = self.reader.lock().unwrap();
                    let _ = guard.remove_channel(crate::terminal::ChannelId::BASIC);
                }
                crate::terminal::Terminal::execute_close_channel(
                    &se_hal,
                    crate::terminal::ChannelId::BASIC,
                    true,
                );
                return Err(e);
            }
        };
        Ok(Some(AidlChannel::new_native_binder(
            self.reader.clone(),
            client_channel_id,
            policy,
            listener,
        )))
    }

    fn openLogicalChannel(
        &self,
        aid: Option<&[u8]>,
        p2: i8,
        listener: &Strong<dyn ISecureElementListener>,
    ) -> Result<Option<Strong<dyn ISecureElementChannel>>> {
        self.trace_caller("openLogicalChannel");
        let aid_slice = aid.unwrap_or(&[]);
        let (policy, se_hal) = {
            let mut guard = self.reader.lock().unwrap();
            if guard.is_session_closed(self.id) {
                return binder_exception(ILLEGAL_STATE, "Session is closed.");
            }
            guard.prepare_open_logical(aid_slice, p2)?
        };
        if policy == AccessPolicy::AccessDenied {
            return Ok(None);
        }
        let Some(log_resp) = Reader::execute_open_logical(&se_hal, aid_slice, p2)
            .inspect_err(|e| Reader::handle_ioerror(&self.reader, e))?
        else {
            return Ok(None);
        };
        let channel_num = log_resp.channelNumber;
        let res = {
            let mut guard = self.reader.lock().unwrap();
            guard.register_logical_channel_opened(self.id, aid_slice, log_resp)
        };
        let client_channel_id = match res {
            Ok(id) => id,
            Err(e) => {
                log::error!(
                    "Failed to register logical channel in RAM, closing hardware channel on chip."
                );
                crate::terminal::Terminal::execute_close_channel(
                    &se_hal,
                    crate::terminal::ChannelId(channel_num),
                    true,
                );
                return Err(e);
            }
        };
        Ok(Some(AidlChannel::new_native_binder(
            self.reader.clone(),
            client_channel_id,
            policy,
            listener,
        )))
    }
}
