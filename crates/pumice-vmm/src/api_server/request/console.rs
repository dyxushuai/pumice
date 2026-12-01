// Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use vmm::rpc_interface::VmmAction;
use vmm::vmm_config::console::ConsoleDeviceConfig;

use super::super::parsed_request::{ParsedRequest, RequestError};
use super::Body;

pub(crate) fn parse_put_console(body: &Body) -> Result<ParsedRequest, RequestError> {
    let cfg = serde_json::from_slice::<ConsoleDeviceConfig>(body.raw())?;
    Ok(ParsedRequest::new_sync(VmmAction::SetConsoleDevice(cfg)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_put_console_request() {
        parse_put_console(&Body::new("invalid_json")).unwrap_err();

        // Unknown field rejected by deny_unknown_fields.
        let body = r#"{
            "uds_path": "/tmp/ctrl.sock",
            "unknown_field": true
        }"#;
        parse_put_console(&Body::new(body)).unwrap_err();

        // Valid minimal config.
        let body = r#"{
            "uds_path": "/tmp/ctrl.sock"
        }"#;
        parse_put_console(&Body::new(body)).unwrap();

        // Valid config with custom spin_window_us.
        let body = r#"{
            "uds_path": "/tmp/ctrl.sock",
            "spin_window_us": 250
        }"#;
        parse_put_console(&Body::new(body)).unwrap();
    }
}
