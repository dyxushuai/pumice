// Copyright 2025 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use vmm::persist::RollbackParams;
use vmm::rpc_interface::VmmAction;

use super::super::parsed_request::{ParsedRequest, RequestError};
use super::Body;

pub(crate) fn parse_put_vm_rollback(body: Option<&Body>) -> Result<ParsedRequest, RequestError> {
    let params = match body {
        None => RollbackParams::default(),
        Some(body) if body.is_empty() => RollbackParams::default(),
        Some(body) => serde_json::from_slice::<RollbackParams>(body.raw())?,
    };
    Ok(ParsedRequest::new_sync(VmmAction::Rollback(params)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api_server::parsed_request::tests::vmm_action_from_request;

    #[test]
    fn test_parse_put_vm_rollback() {
        // Empty / omitted body uses default RollbackParams.
        assert_eq!(
            vmm_action_from_request(parse_put_vm_rollback(None).unwrap()),
            VmmAction::Rollback(RollbackParams { epoch_id: None })
        );
        assert_eq!(
            vmm_action_from_request(parse_put_vm_rollback(Some(&Body::new(""))).unwrap()),
            VmmAction::Rollback(RollbackParams { epoch_id: None })
        );
        assert_eq!(
            vmm_action_from_request(parse_put_vm_rollback(Some(&Body::new("{}"))).unwrap()),
            VmmAction::Rollback(RollbackParams { epoch_id: None })
        );

        // Explicit epoch_id is parsed.
        assert_eq!(
            vmm_action_from_request(
                parse_put_vm_rollback(Some(&Body::new(r#"{"epoch_id": 42}"#))).unwrap()
            ),
            VmmAction::Rollback(RollbackParams { epoch_id: Some(42) })
        );

        // Unknown fields are rejected.
        parse_put_vm_rollback(Some(&Body::new(r#"{"unexpected": true}"#))).unwrap_err();
    }
}
