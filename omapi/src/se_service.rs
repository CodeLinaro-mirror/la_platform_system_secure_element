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

use crate::{
    aidl_reader::AidlReader,
    reader::Reader,
    system_services::{SystemServices, WaitForReader},
    utils::{TraceResultExt, binder_exception, create_exception_status},
};
use android_se_omapi::aidl::android::se::omapi::{
    ISecureElementReader::ISecureElementReader,
    ISecureElementService::{BnSecureElementService, ISecureElementService},
};
use binder::{ExceptionCode::ILLEGAL_ARGUMENT, Result, Strong};
use log::{debug, error, info, trace};
use rustutils::android::system_properties;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};
use strum::IntoEnumIterator;
use strum_macros::EnumIter;

const ESE_PREFIX: &str = "eSE";
const SIM_PREFIX: &str = "SIM";
/// Matches `multi_sim_config` in [TelephonyProperties.sysprop](file://../../../../libsysprop/srcs/android/sysprop/TelephonyProperties.sysprop) (`persist.radio.multisim.config`).
const MULTISIM_PROP: &str = "persist.radio.multisim.config";

struct ReaderRefs {
    reader_arc: Arc<Mutex<Reader>>,
    binder_ref: Strong<dyn ISecureElementReader>,
}

type ReadersMap = Mutex<BTreeMap<String, ReaderRefs>>;

#[derive(Debug, EnumIter)]
enum ReaderType {
    ExternalSe,
    Sim,
}

impl ReaderType {
    fn prefix(&self) -> &str {
        match self {
            ReaderType::ExternalSe => ESE_PREFIX,
            ReaderType::Sim => SIM_PREFIX,
        }
    }

    fn wait_for_first(&self) -> bool {
        match self {
            ReaderType::ExternalSe => !cfg!(feature = "sim_not_required"),
            ReaderType::Sim => !cfg!(feature = "ese_not_required"),
        }
    }
}

/// [`SecureElementService`] implements the secure element service.  It allows clients to query
/// for the list of available [`Reader`]s and retrieve one, and to query whether a client should
/// be allowed to receive NFC events related to a reader and AID.  It's also responsible for
/// enumerating the available [`Reader`]s on startup.
pub struct SecureElementService {
    readers: Arc<ReadersMap>,
}

impl SecureElementService {
    /// Creates a new [`SecureElementService`] and enumerates all available Secure Element
    /// readers.
    pub fn new_native_binder(
        system_services: Arc<dyn SystemServices>,
    ) -> Strong<dyn ISecureElementService> {
        info!("Enumerating readers");

        let mut readers = BTreeMap::new();
        for reader_type in ReaderType::iter() {
            readers.extend(enumerate_readers(reader_type, &system_services));
        }
        debug!("Done enumerating readers, found: {:?}", readers.keys());

        let readers_arc = Arc::new(Mutex::new(readers));

        // Spawn the Multi-SIM Property Watcher thread
        spawn_multisim_watcher(readers_arc.clone(), system_services);

        BnSecureElementService::new_binder(
            SecureElementService { readers: readers_arc },
            binder::BinderFeatures::default(),
        )
    }
}

/// Spawns a background thread to monitor the Multi-SIM configuration property.
fn spawn_multisim_watcher(readers_map: Arc<ReadersMap>, system_services: Arc<dyn SystemServices>) {
    thread::spawn(move || {
        info!("Multi-SIM Watcher thread active for {}", MULTISIM_PROP);

        let mut watcher: system_properties::PropertyWatcher =
            match system_properties::PropertyWatcher::new(MULTISIM_PROP) {
                Ok(w) => w,
                Err(e) => {
                    error!("Failed to create property watcher for {}: {:?}", MULTISIM_PROP, e);
                    return;
                }
            };

        loop {
            // Blocks until the property physically changes in the system (or is first observed)
            match watcher.wait(None) {
                Ok(_) => {
                    let prop_value = system_properties::read(MULTISIM_PROP)
                        .unwrap_or_else(|_| Some("ssss".to_string()))
                        .unwrap_or("ssss".to_string());

                    info!("Multi-SIM config change detected in system properties: {}", prop_value);

                    let sim_count = match prop_value.to_lowercase().as_str() {
                        "dsds" | "dsda" => 2,
                        "tsts" => 3,
                        _ => 1,
                    };

                    refresh_terminals(&readers_map, sim_count, &system_services);
                }
                Err(e) => {
                    error!("Property watcher wait error: {:?}", e);
                    thread::sleep(Duration::from_secs(1));
                }
            }
        }
    });
}

/// Dynamic terminal refresh logic.
fn refresh_terminals(
    readers_map: &ReadersMap,
    active_sim_count: i32,
    system_services: &Arc<dyn SystemServices>,
) {
    info!("refresh_terminals: active_sim_count = {}", active_sim_count);
    let mut readers = readers_map.lock().unwrap();

    let to_remove: Vec<String> = readers
        .keys()
        .filter(|name| {
            if let Some(index_str) = name.strip_prefix(SIM_PREFIX) {
                if let Ok(index) = index_str.parse::<i32>() {
                    return index > active_sim_count;
                }
            }
            false
        })
        .cloned()
        .collect();

    for name in to_remove {
        info!("Removing terminal: {}", name);
        if let Some(reader_refs) = readers.remove(&name) {
            let mut reader = reader_refs.reader_arc.lock().unwrap();
            reader.close_sessions(crate::terminal::SendSelectOnClose(false));
        }
    }

    for index in 1..=active_sim_count {
        let name = build_reader_name(SIM_PREFIX, index as usize);
        if let std::collections::btree_map::Entry::Vacant(e) = readers.entry(name.clone()) {
            info!("Adding terminal: {}", name);
            let wait_for_reader = WaitForReader(index == 1);
            match Reader::new_arc(&name, wait_for_reader, system_services.clone()) {
                Ok(reader_arc) => {
                    let binder_ref = AidlReader::new_native_binder(reader_arc.clone());
                    e.insert(ReaderRefs { reader_arc, binder_ref });
                }
                Err(e) => {
                    error!("Failed to add terminal {}: {:?}", name, e);
                }
            }
        }
    }

    info!("Terminal refresh complete. Active readers: {:?}", readers.keys());
}

impl binder::Interface for SecureElementService {
    fn dump(
        &self,
        writer: &mut dyn std::io::Write,
        _args: &[&std::ffi::CStr],
    ) -> std::result::Result<(), binder::StatusCode> {
        let readers = self.readers.lock().unwrap();
        info!("SecureElementService::dump called, found {} readers", readers.len());
        for (name, reader_refs) in &*readers {
            info!("Dumping reader: {}", name);
            let mut reader = reader_refs.reader_arc.lock().unwrap();
            if !reader.rules_read() {
                if let Err(e) = reader.update_rules() {
                    error!("Failed to update rules for reader {name} during dump: {e}");
                }
            }
            reader.dump(writer).map_err(|e| {
                error!("Failed to dump reader {name}: {e}");
                binder::StatusCode::INVALID_OPERATION
            })?;
        }
        Ok(())
    }
}

impl ISecureElementService for SecureElementService {
    fn getReaders(&self) -> Result<Vec<String>> {
        let readers = self.readers.lock().unwrap();
        let active_readers: Vec<String> = readers
            .iter()
            .filter(|(_, refs)| refs.reader_arc.lock().unwrap().is_connected())
            .map(|(name, _)| name.clone())
            .collect();
        Ok(active_readers).trace("getReaders")
    }

    fn getReader(&self, reader: &str) -> Result<Strong<dyn ISecureElementReader>> {
        let readers = self.readers.lock().unwrap();
        readers
            .get(reader)
            .map(|se_binder| se_binder.binder_ref.clone())
            .ok_or_else(|| create_invalid_reader_exception(reader))
    }

    fn isNfcEventAllowed(
        &self,
        reader: &str,
        aid: Option<&[u8]>,
        package_names: Option<&[Option<String>]>,
        user_id: i32,
    ) -> Result<Option<Vec<bool>>> {
        let package_names = filter_out_none_or_empty(package_names.unwrap_or_default());
        if package_names.is_empty() {
            return binder_exception(ILLEGAL_ARGUMENT, "No package names specified");
        }

        let readers = self.readers.lock().unwrap();
        let result = readers
            .get(reader)
            .ok_or_else(|| create_invalid_reader_exception(reader))?
            .reader_arc
            .lock()
            .unwrap()
            .is_nfc_event_allowed(aid, &package_names, user_id)
            .trace("isNfcEventAllowed")?;
        Ok(Some(result))
    }
}

fn enumerate_readers(
    reader_type: ReaderType,
    system_services: &Arc<dyn SystemServices>,
) -> BTreeMap<String, ReaderRefs> {
    let mut result = BTreeMap::new();
    let mut index = 1;

    loop {
        let name = build_reader_name(reader_type.prefix(), index);
        info!("Checking if terminal {name} is available (index: {index}).");

        let wait = if index == 1 && reader_type.wait_for_first() {
            info!("Reader of type {reader_type:?} is required");
            true
        } else {
            false
        };

        match Reader::new_arc(&name, WaitForReader(wait), system_services.clone()) {
            Ok(reader_arc) => {
                trace!("Added reader {name}");
                let binder_ref = AidlReader::new_native_binder(reader_arc.clone());
                result.insert(name, ReaderRefs { reader_arc, binder_ref });
                index += 1;
            }
            Err(e) => {
                // TODO: Distinguish between "doesn't exist" and "binder error".
                info!("Got error {e} checking terminal {name}");
                return result;
            }
        }
    }
}

fn build_reader_name(name_prefix: &str, index: usize) -> String {
    format!("{name_prefix}{index}")
}

fn filter_out_none_or_empty(package_names: &[Option<String>]) -> Vec<String> {
    package_names
        .iter()
        .filter_map(|name_opt| match name_opt {
            Some(name) if !name.is_empty() => Some(name.clone()),
            _ => None,
        })
        .collect()
}

fn create_invalid_reader_exception(reader: &str) -> binder::Status {
    create_exception_status(ILLEGAL_ARGUMENT, &format!("Reader: {reader} not supported."))
}
