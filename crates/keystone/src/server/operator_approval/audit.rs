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
//
// SPDX-License-Identifier: Apache-2.0
//! CADF records of granted and refused operator approvals (ADR 0050).

use uuid::Uuid;

use cadf::sanitize::sanitize_audit_value;
use cadf::{
    AuditDispatcher, CadfEvent, CadfEventPayload, Initiator, Observer, Outcome, OutcomeReason,
    Target,
};
use openstack_keystone_api_types::v4::operator_approval::ApprovalIntent;
use openstack_keystone_core::audit_context;
use openstack_keystone_core::cadf_hook::with_request_address;

/// Exchange of a signed challenge for an approval.
pub(super) const GRANT: &str = "operator_approval/grant";
/// Enforcement of the approval on an admin request.
pub(super) const AUTHORIZE: &str = "operator_approval/authorize";

const TARGET_TYPE: &str = "service/security/keystone/operator_approval";

/// Target of a request. The query string is left out, since filters may hold
/// names.
pub(super) fn request_target(method: &str, path: &str) -> String {
    let path = path.split_once('?').map_or(path, |(path, _)| path);
    format!("request/{method}{path}")
}

/// Target of what an operator was asked to approve.
pub(super) fn intent_target(intent: &ApprovalIntent) -> String {
    match intent {
        ApprovalIntent::Session { scope } => format!("session/{scope}"),
        ApprovalIntent::Request { method, path, .. } => request_target(method, path),
    }
}

/// Who and what a record is about.
#[derive(Clone, Copy, Default)]
pub(super) struct Subject<'a> {
    /// SVID of the workload that runs the CLI.
    pub svid: Option<&'a str>,
    /// Audit identifier of the operator, once known.
    pub operator: Option<&'a str>,
    pub target: Option<&'a str>,
}

/// Build the signed record. `refusal` is `None` for a success.
///
/// It replaces the generic perimeter record of the request.
pub(super) fn record(
    dispatcher: &AuditDispatcher,
    action: &str,
    subject: Subject<'_>,
    refusal: Option<&'static str>,
) -> CadfEvent {
    let node_id = dispatcher.node_id().to_string();
    let initiator = Initiator::new(
        subject
            .svid
            .map_or_else(|| "unknown".to_string(), sanitize_audit_value),
        None,
        None,
        None,
    )
    .with_host_id(subject.operator.map(sanitize_audit_value));
    let outcome = if refusal.is_some() {
        Outcome::Failure
    } else {
        Outcome::Success
    };
    audit_context::mark_perimeter_emitted();
    CadfEventPayload::new(
        format!("{node_id}:{}", Uuid::new_v4()),
        "1.1".to_string(),
        audit_context::correlation_id().unwrap_or_else(|| "unknown".to_string()),
        chrono::Utc::now().to_rfc3339(),
        action.to_string(),
        outcome,
        refusal.map(OutcomeReason::literal),
        with_request_address(initiator),
        Target::new(subject.target.unwrap_or("unknown"), TARGET_TYPE),
        Observer::new(
            node_id.clone(),
            format!("service/security/keystone/{node_id}"),
        ),
    )
    .sign(dispatcher)
}
