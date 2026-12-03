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

use openstack_keystone_core_types::catalog as provider_types;

use crate::v3::endpoint_group as api_types;

impl From<provider_types::EndpointGroup> for api_types::EndpointGroup {
    fn from(value: provider_types::EndpointGroup) -> Self {
        Self {
            id: value.id,
            links: None,
            name: value.name,
            description: value.description,
            filters: value.filters,
        }
    }
}

impl From<api_types::EndpointGroupListParameters> for provider_types::EndpointGroupListParameters {
    fn from(value: api_types::EndpointGroupListParameters) -> Self {
        Self { name: value.name }
    }
}

impl From<api_types::EndpointGroupCreateRequest> for provider_types::EndpointGroupCreate {
    fn from(value: api_types::EndpointGroupCreateRequest) -> Self {
        Self {
            description: value.endpoint_group.description,
            filters: value.endpoint_group.filters,
            id: None,
            name: value.endpoint_group.name,
        }
    }
}

impl From<api_types::EndpointGroupUpdateRequest> for provider_types::EndpointGroupUpdate {
    fn from(value: api_types::EndpointGroupUpdateRequest) -> Self {
        Self {
            description: value.endpoint_group.description,
            filters: value.endpoint_group.filters,
            name: value.endpoint_group.name,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_request_has_no_id() {
        let req: api_types::EndpointGroupCreateRequest =
            serde_json::from_str(r#"{"endpoint_group":{"name":"n","filters":{"service_id":"s"}}}"#)
                .unwrap();
        let res: provider_types::EndpointGroupCreate = req.into();
        assert_eq!(None, res.id);
        assert_eq!("n", res.name);
        assert_eq!("s", res.filters["service_id"]);
    }

    #[test]
    fn update_request_is_partial() {
        let req: api_types::EndpointGroupUpdateRequest =
            serde_json::from_str(r#"{"endpoint_group":{"description":"d"}}"#).unwrap();
        let res: provider_types::EndpointGroupUpdate = req.into();
        assert_eq!(Some("d".to_string()), res.description);
        assert_eq!(None, res.name);
        assert_eq!(None, res.filters);
    }
}
