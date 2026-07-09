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

//! Direct socket-based client for reporting metrics to statsd.
//! Bypasses libstatssocket.so to allow logging from early_hal processes.

use log::{debug, error};
use std::os::unix::net::UnixDatagram;
use std::time::{SystemTime, UNIX_EPOCH};

const STATSDW_SOCKET_PATH: &str = "/dev/socket/statsdw";

// Android Log IDs from log.h
const LOG_ID_STATS: u8 = 0x05;

// StatsEvent Tag (kStatsEventTag = 1937006964 / 0x73746174 / "tats")
const K_STATS_EVENT_TAG: i32 = 1937006964;

// Type IDs from stats_event.cpp
const INT32_TYPE: u8 = 0x00;
const INT64_TYPE: u8 = 0x01;
const STRING_TYPE: u8 = 0x02;
const OBJECT_TYPE: u8 = 0x07;

/// Returns the elapsed real time in nanoseconds since boot (CLOCK_BOOTTIME),
/// matching Java's SystemClock.elapsedRealtimeNanos().
fn get_elapsed_realtime_nanos() -> i64 {
    match nix::time::clock_gettime(nix::time::ClockId::CLOCK_BOOTTIME) {
        Ok(ts) => (ts.tv_sec() as i64) * 1_000_000_000 + (ts.tv_nsec() as i64),
        Err(_) => 0,
    }
}

/// SeStateChanged State initialized.
pub const SE_STATE_INITIALIZED: i32 = 1;
/// SeStateChanged State disconnected.
pub const SE_STATE_DISCONNECTED: i32 = 2;
/// SeStateChanged State connected.
pub const SE_STATE_CONNECTED: i32 = 3;
/// SeStateChanged State halcrash.
pub const SE_STATE_HALCRASH: i32 = 4;

/// SeOmapiReported Operation open channel.
pub const SE_OP_OPEN_CHANNEL: i32 = 1;

/// Direct client for writing to /dev/socket/statsdw
pub struct StatsClient {
    buffer: Vec<u8>,
    num_elements: u8,
}

impl StatsClient {
    /// Create a new event buffer for the given atom ID.
    pub fn new(atom_id: i32) -> Self {
        let mut client = StatsClient { buffer: Vec::with_capacity(128), num_elements: 0 };

        // 1. android_log_header_t (11 bytes)
        // - id (1 byte)
        client.buffer.push(LOG_ID_STATS);

        // - tid (2 bytes)
        let tid = std::process::id() as u16;
        client.buffer.extend_from_slice(&tid.to_le_bytes());

        // - realtime (8 bytes: sec + nsec)
        let realtime = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        client.buffer.extend_from_slice(&(realtime.as_secs() as u32).to_le_bytes());
        client.buffer.extend_from_slice(&realtime.subsec_nanos().to_le_bytes());

        // 2. android_event_header_t (4 bytes)
        client.buffer.extend_from_slice(&K_STATS_EVENT_TAG.to_le_bytes());

        // 3. Payload Root Object (2 bytes)
        client.buffer.push(OBJECT_TYPE);
        client.buffer.push(0); // Placeholder for count (Index 16)

        // 4. Field 1: Timestamp (INT64: Elapsed real time since boot in nanoseconds)
        let now_ns = get_elapsed_realtime_nanos();
        client.write_int64(now_ns);

        // 5. Field 2: Atom ID (INT32)
        client.write_int32(atom_id);

        client
    }

    fn write_int32(&mut self, value: i32) {
        self.buffer.push(INT32_TYPE);
        self.buffer.extend_from_slice(&value.to_le_bytes());
        self.num_elements += 1;
    }

    fn write_int64(&mut self, value: i64) {
        self.buffer.push(INT64_TYPE);
        self.buffer.extend_from_slice(&value.to_le_bytes());
        self.num_elements += 1;
    }

    fn write_string(&mut self, value: &str) {
        self.buffer.push(STRING_TYPE);
        self.buffer.extend_from_slice(&(value.len() as i32).to_le_bytes());
        self.buffer.extend_from_slice(value.as_bytes());
        self.num_elements += 1;
    }

    pub fn add_i32(mut self, value: i32) -> Self {
        self.write_int32(value);
        self
    }

    pub fn add_string(mut self, value: &str) -> Self {
        self.write_string(value);
        self
    }

    pub fn send(mut self) {
        // Update the number of elements at index 16
        self.buffer[16] = self.num_elements;

        debug!(
            "OMAPI.Metrics: Final Payload ({} elements, {} bytes): {:02x?}",
            self.num_elements,
            self.buffer.len(),
            self.buffer
        );

        match UnixDatagram::unbound() {
            Ok(socket) => {
                let _ = socket.set_nonblocking(true);
                if let Err(e) = socket.send_to(&self.buffer, STATSDW_SOCKET_PATH) {
                    error!("StatsClient: Could not send to socket: {}", e);
                }
            }
            Err(e) => {
                error!("StatsClient: Could not create socket: {}", e);
            }
        }
    }
}

/// Helper to log Atom 140 (SeStateChanged)
pub fn log_se_state_changed(state: i32, reason: &str, terminal: &str) {
    StatsClient::new(140).add_i32(state).add_string(reason).add_string(terminal).send();
}

/// Helper to log Atom 141 (SeOmapiReported)
pub fn log_se_omapi_reported(operation: i32, terminal: &str, identity: &str) {
    StatsClient::new(141).add_i32(operation).add_string(terminal).add_string(identity).send();
}

#[cfg(test)]
mod test {
    use super::*;
    use googletest::prelude::*;
    use googletest::test as gtest;

    #[gtest]
    fn test_stats_client_new_header() {
        let client = StatsClient::new(140);
        assert_that!(client.buffer[0], eq(LOG_ID_STATS));
        let tid = u16::from_le_bytes([client.buffer[1], client.buffer[2]]);
        assert_that!(tid, eq(std::process::id() as u16));
        let tag = i32::from_le_bytes(client.buffer[11..15].try_into().unwrap());
        assert_that!(tag, eq(K_STATS_EVENT_TAG));
        assert_that!(client.buffer[15], eq(OBJECT_TYPE));
        assert_that!(client.buffer[16], eq(0));
        assert_that!(client.buffer[17], eq(INT64_TYPE));
        assert_that!(client.buffer[26], eq(INT32_TYPE));
        let atom = i32::from_le_bytes(client.buffer[27..31].try_into().unwrap());
        assert_that!(atom, eq(140));
    }

    #[gtest]
    fn test_stats_client_add_elements() {
        let client = StatsClient::new(141)
            .add_i32(SE_OP_OPEN_CHANNEL)
            .add_string("eSE1")
            .add_string("com.android.test");
        assert_that!(client.num_elements, eq(5));

        // Field 3: Operation (INT32)
        assert_that!(client.buffer[31], eq(INT32_TYPE));
        let op = i32::from_le_bytes(client.buffer[32..36].try_into().unwrap());
        assert_that!(op, eq(SE_OP_OPEN_CHANNEL));

        // Field 4: Terminal name (STRING)
        assert_that!(client.buffer[36], eq(STRING_TYPE));
        let term_len = i32::from_le_bytes(client.buffer[37..41].try_into().unwrap());
        assert_that!(term_len, eq(4));
        assert_that!(&client.buffer[41..45], eq(b"eSE1"));

        // Field 5: Package identity (STRING)
        assert_that!(client.buffer[45], eq(STRING_TYPE));
        let id_len = i32::from_le_bytes(client.buffer[46..50].try_into().unwrap());
        assert_that!(id_len, eq(16));
        assert_that!(&client.buffer[50..66], eq(b"com.android.test"));
    }

    #[gtest]
    fn test_log_helpers_and_send() {
        log_se_state_changed(SE_STATE_INITIALIZED, "INIT", "eSE1");
        log_se_state_changed(SE_STATE_CONNECTED, "CONNECTED", "eSE1");
        log_se_state_changed(SE_STATE_DISCONNECTED, "DISCONNECTED", "eSE1");
        log_se_state_changed(SE_STATE_HALCRASH, "HALCRASH", "eSE1");
        log_se_omapi_reported(SE_OP_OPEN_CHANNEL, "eSE1", "com.android.test");
    }

    #[gtest]
    fn test_get_elapsed_realtime_nanos() {
        let ns = get_elapsed_realtime_nanos();
        assert_that!(ns, gt(0));
    }
}
