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
use openraft::raft::AppendError;

use crate::pb;
use crate::types::AppendResult;

impl From<AppendResult> for pb::raft::AppendEntriesResponse {
    fn from(result: AppendResult) -> Self {
        match result {
            Ok(Some(log_id)) => pb::raft::AppendEntriesResponse {
                rejected_by: None,
                conflict: false,
                last_log_id: Some(log_id.into()),
            },
            Ok(None) => pb::raft::AppendEntriesResponse {
                rejected_by: None,
                conflict: false,
                last_log_id: None,
            },
            Err(AppendError::Conflict { log_id, .. }) => pb::raft::AppendEntriesResponse {
                rejected_by: None,
                conflict: true,
                last_log_id: Some(log_id.into()),
            },
            Err(AppendError::HigherVote(vote)) => pb::raft::AppendEntriesResponse {
                rejected_by: Some(vote),
                conflict: false,
                last_log_id: None,
            },
        }
    }
}
