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

use openstack_keystone_core_types::auth::AuthenticationContext;

use crate::auth::tests::make_user_identity;
use crate::tests::get_mocked_state;

use super::*;
use crate::auth::*;

#[tokio::test]
async fn test_execution_context_has_auth_true_when_authenticated() {
    let state = get_mocked_state(None, None).await;
    let sctx = SecurityContext::test_build()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity("uid"))
        .build();
    let validated = ValidatedSecurityContext::test_new(sctx);
    let exec_ctx = ExecutionContext::from_auth(&state, &validated);
    assert!(exec_ctx.has_auth());
}

#[tokio::test]
async fn test_execution_context_has_auth_false_when_internal() {
    let state = get_mocked_state(None, None).await;
    let exec_ctx = ExecutionContext::internal(&state);
    assert!(!exec_ctx.has_auth());
}
