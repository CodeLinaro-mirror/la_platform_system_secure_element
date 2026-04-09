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

//! Utility functions and types, notably tools for creating binder exceptions and easy tracing of
//! return values.

use crate::{
    access_enforcer::RefreshTagDo,
    terminal::{Apdu, ApduResponse},
};
use binder::{self, ExceptionCode, Result};
use std::error::Error;

/// SE service errors
pub enum ServiceSpecificException {
    /// IO error communicating with SE.
    IoError = 1,
    /// No such Secure Element is configured.
    NoSuchElement = 2,
    /// Secure Element is not present (e.g. SIM is not inserted).
    SecureElementNotPresent = 3,
    /// Secure Element is not connected.
    SecureElementNotConnected = 4,
}

/// Set up logging.  By default, we log "info" and higher on user builds, and "debug" or higher on
/// userdebug and eng builds.
///
/// Sensitive data may only be logged with [`se_service::sensitive`], which logs at the "trace"
/// level.  It is disabled unless the service is built with feature "log_sensitive_data" enabled,
/// which may only be enabled in local developer builds for test devices.  Enabling that feature
/// also enables "trace" logging, which is rather verbose.
pub fn initialize_logging(tag: &str, debuggable_build: bool) {
    let log_level = if cfg!(any(feature = "log_sensitive_data", test)) {
        log::LevelFilter::Trace
    } else if debuggable_build {
        log::LevelFilter::Debug
    } else {
        log::LevelFilter::Info
    };

    android_logger::init_once(
        android_logger::Config::default()
            .with_tag(tag)
            .with_max_level(log_level)
            .with_log_buffer(android_logger::LogId::System)
            .format(|buf, record| {
                writeln!(
                    buf,
                    "{}:{} - {}",
                    record.file().unwrap_or("unknown"),
                    record.line().unwrap_or(0),
                    record.args()
                )
            }),
    );
}

/// Create a [`binder::Result`] containing a service-specific exception.
pub fn service_specific_exception<T>(error: ServiceSpecificException, message: &str) -> Result<T> {
    Err(binder::Status::new_service_specific_error_str(error as i32, Some(message)))
}

/// Create a [`binder::Result`]` containing an error with the specified [`ExceptionCode`] and
/// message.
pub fn binder_exception<T>(exception_code: ExceptionCode, message: &str) -> Result<T> {
    Err(create_exception_status(exception_code, message))
}

/// Create a [`binder::Status`] with the specified [`ExceptionCode`] and message. Wrap in [`Err`]
/// to create a [`binder::Result`] (or use [`binder_exception`]).
pub fn create_exception_status(exception_code: ExceptionCode, message: &str) -> binder::Status {
    binder::Status::new_exception_str(exception_code, Some(message))
}

/// The [`sensitive`] macro is used for logging sensitive data.  It logs at
/// [`log::LevelFilter::Trace`], but only if sensitive logging is allowed, either because the
/// "log_sensitive_data" feature is enabled or because we're building in a test configuration.
#[macro_export]
macro_rules! sensitive {
    ($fmt:expr_2021 $(, $args:expr_2021)* ) => {
        #[cfg(any(feature = "log_sensitive_data", test))]
            trace!($fmt $(, $args)*);
        }
    }

/// An object that provides a string for tracing.
trait Traceable {
    fn trace_string(&self) -> String;
}

/// Enable tracing of two-tuples.
impl<A, B> Traceable for (A, B)
where
    A: std::fmt::Debug,
    B: std::fmt::Debug,
{
    fn trace_string(&self) -> String {
        format!("{self:?}")
    }
}

/// Enable tracing of [`Vec<u8>`].
impl Traceable for Vec<u8> {
    fn trace_string(&self) -> String {
        hex::encode(self)
    }
}

impl<T> Traceable for Option<T>
where
    T: Traceable,
{
    fn trace_string(&self) -> String {
        match self {
            Some(value) => format!("Some({})", value.trace_string()),
            None => "None".to_string(),
        }
    }
}

macro_rules! trace_debug {
    ($t:ty) => {
        impl Traceable for $t {
            fn trace_string(&self) -> String {
                format!("{self:?}")
            }
        }
    };
}

trace_debug!(());
trace_debug!(Apdu);
trace_debug!(ApduResponse);
trace_debug!(RefreshTagDo);
trace_debug!(bool);
trace_debug!(Vec<bool>);
trace_debug!(Vec<String>);

/// Provide an easy way to trace [`Traceable`] values that are about to be returned.  That is,
/// supposing `result` is [`Traceable`] and is being returned from a function:
///
/// ```
/// result.trace("context")
/// ```
///
/// will output `result` in a trace message, then return it.  Likewise `sensitive()` can be used
/// to trace a sensitive value, but only if sensitive logging is allowed.
pub trait TraceResultExt {
    /// Trace self, adding context string, and returns self, for additional processing.
    fn trace(self, context: &str) -> Self;

    /// Trace self as above, but only if feature `log_sensitive_data` is enabled, or if this is a
    /// test build.  In other builds, do nothing.
    fn sensitive(self, context: &str) -> Self
    where
        Self: std::marker::Sized,
    {
        if cfg!(any(feature = "log_sensitive_data", test)) {
            Self::trace(self, context)
        } else {
            self
        }
    }
}

impl<T, E> TraceResultExt for std::result::Result<T, E>
where
    T: Traceable,
    E: Error,
{
    fn trace(self, context: &str) -> Self {
        log::trace!(
            "{context} result: {}",
            match self.as_ref() {
                Ok(v) => format!("Ok({})", v.trace_string()),
                Err(e) => format!("Err({e})"),
            }
        );
        self
    }
}
