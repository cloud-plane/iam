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

//! # Endpoint group REST resource types
//!
//! `/v3/OS-EP-FILTER/endpoint_groups`.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(feature = "validate")]
use validator::Validate;

/// The endpoint group data.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "validate", derive(validator::Validate))]
pub struct EndpointGroup {
    /// Endpoint group ID.
    #[cfg_attr(feature = "validate", validate(length(min = 1, max = 64)))]
    pub id: String,

    /// Links of the resource.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub links: Option<crate::ResourceLinks>,

    /// The endpoint group name.
    #[cfg_attr(feature = "validate", validate(length(min = 1, max = 255)))]
    pub name: String,

    /// The endpoint group description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,

    /// The filters (`interface`, `service_id`, `region_id`) selecting the
    /// endpoints of the group.
    #[cfg_attr(feature = "openapi", schema(inline, additional_properties))]
    pub filters: HashMap<String, Value>,
}

/// Endpoint group response.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "validate", derive(validator::Validate))]
pub struct EndpointGroupResponse {
    /// Endpoint group object.
    #[cfg_attr(feature = "validate", validate(nested))]
    pub endpoint_group: EndpointGroup,
}

/// Endpoint groups.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "validate", derive(validator::Validate))]
pub struct EndpointGroupList {
    /// Collection of endpoint group objects.
    #[cfg_attr(feature = "validate", validate(nested))]
    pub endpoint_groups: Vec<EndpointGroup>,
}

/// Endpoint group list query parameters.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::IntoParams))]
#[cfg_attr(feature = "validate", derive(validator::Validate))]
pub struct EndpointGroupListParameters {
    /// Filters the response by an endpoint group name.
    #[cfg_attr(feature = "validate", validate(length(max = 255)))]
    pub name: Option<String>,
}

/// Endpoint group create data.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "validate", derive(validator::Validate))]
pub struct EndpointGroupCreate {
    /// The endpoint group name.
    #[cfg_attr(feature = "validate", validate(length(min = 1, max = 255)))]
    pub name: String,

    /// The endpoint group description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,

    /// The filters selecting the endpoints of the group.
    #[cfg_attr(feature = "openapi", schema(inline, additional_properties))]
    pub filters: HashMap<String, Value>,
}

/// Endpoint group create request.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "validate", derive(validator::Validate))]
pub struct EndpointGroupCreateRequest {
    /// Endpoint group object.
    #[cfg_attr(feature = "validate", validate(nested))]
    pub endpoint_group: EndpointGroupCreate,
}

/// Endpoint group update data.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "validate", derive(validator::Validate))]
pub struct EndpointGroupUpdate {
    /// New endpoint group name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "validate", validate(length(min = 1, max = 255)))]
    pub name: Option<String>,

    /// New endpoint group description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,

    /// New filters (replace the existing ones).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(inline, additional_properties))]
    pub filters: Option<HashMap<String, Value>>,
}

/// Endpoint group update request.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "validate", derive(validator::Validate))]
pub struct EndpointGroupUpdateRequest {
    /// Endpoint group object.
    #[cfg_attr(feature = "validate", validate(nested))]
    pub endpoint_group: EndpointGroupUpdate,
}
