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
//! # OpenStack Keystone Raft driver for the catalog provider
//!
//! Every resource has a keyspace of its own and is keyed by its ID:
//! `catalog_region`, `catalog_service`, `catalog_endpoint` and
//! `catalog_endpoint_group`. The associations of the projects with endpoints
//! and endpoint groups live in `catalog_project_endpoint` and
//! `catalog_project_endpoint_group`, keyed `<project length>:<project>:<id>`,
//! so the associations of a project are a key range.
//!
//! The storage has no foreign keys. The driver checks that the service and the
//! region of an endpoint exist when the endpoint is written, refuses to delete
//! a service or a region something still refers to, and removes the
//! associations of a deleted endpoint or endpoint group. A reader skips a
//! reference that was left dangling by a concurrent write.
//!
//! The catalog is assembled for every token that carries one, so it is kept in
//! memory for one revision of the service and the endpoint keyspaces. The
//! leader vouches for the revision, and a node that cannot reads the keyspaces
//! through.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

use openstack_keystone_core::catalog::backend::CatalogBackend;
use openstack_keystone_core::catalog::{CatalogEntries, CatalogProviderError};
use openstack_keystone_core::keystone::ServiceState;
use openstack_keystone_core::plugin_manager::BackendRegistration;
use openstack_keystone_core_types::ListPagination;
use openstack_keystone_core_types::catalog::*;
use openstack_keystone_distributed_storage::{
    ApiStoreError, Metadata, Mutation, ReadConsistency, StorageApi, StoreDataEnvelope,
    require_no_conflict,
};

/// Keyspace of the regions.
const REGION: &str = "catalog_region";
/// Keyspace of the services.
const SERVICE: &str = "catalog_service";
/// Keyspace of the endpoints.
const ENDPOINT: &str = "catalog_endpoint";
/// Keyspace of the endpoint groups.
const ENDPOINT_GROUP: &str = "catalog_endpoint_group";
/// Keyspace of the associations of projects with endpoints.
const PROJECT_ENDPOINT: &str = "catalog_project_endpoint";
/// Keyspace of the associations of projects with endpoint groups.
const PROJECT_ENDPOINT_GROUP: &str = "catalog_project_endpoint_group";

/// A stored region.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct RegionRecord {
    description: Option<String>,
    /// The additional properties as a JSON object. A string, so that the
    /// storage format does not depend on how a value is encoded.
    extra: String,
    id: String,
    parent_region_id: Option<String>,
}

/// A stored service.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct ServiceRecord {
    enabled: bool,
    extra: String,
    id: String,
    r#type: Option<String>,
}

/// A stored endpoint.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct EndpointRecord {
    enabled: bool,
    extra: String,
    id: String,
    interface: String,
    region_id: Option<String>,
    service_id: String,
    url: String,
}

/// A stored endpoint group.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct EndpointGroupRecord {
    description: Option<String>,
    /// The filters as a JSON object.
    filters: String,
    id: String,
    name: String,
}

fn new_id(id: Option<String>) -> String {
    id.unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string())
}

fn to_json(map: &HashMap<String, Value>) -> Result<String, CatalogProviderError> {
    Ok(serde_json::to_string(map)?)
}

fn from_json(value: &str) -> Result<HashMap<String, Value>, CatalogProviderError> {
    Ok(serde_json::from_str(value)?)
}

impl RegionRecord {
    fn new(params: RegionCreate) -> Result<Self, CatalogProviderError> {
        Ok(Self {
            description: params.description,
            extra: to_json(&params.extra)?,
            id: new_id(params.id),
            parent_region_id: params.parent_region_id,
        })
    }

    fn to_region(&self) -> Result<Region, CatalogProviderError> {
        Ok(Region {
            // An empty description is none, as in the SQL driver.
            description: self.description.clone().filter(|d| !d.is_empty()),
            extra: from_json(&self.extra)?,
            id: self.id.clone(),
            parent_region_id: self.parent_region_id.clone(),
        })
    }
}

impl ServiceRecord {
    fn new(params: ServiceCreate) -> Result<Self, CatalogProviderError> {
        Ok(Self {
            enabled: params.enabled,
            extra: to_json(&params.extra)?,
            id: new_id(params.id),
            r#type: params.r#type,
        })
    }

    fn to_service(&self) -> Result<Service, CatalogProviderError> {
        Ok(Service {
            enabled: self.enabled,
            extra: from_json(&self.extra)?,
            id: self.id.clone(),
            r#type: self.r#type.clone(),
        })
    }
}

impl EndpointRecord {
    fn new(params: EndpointCreate) -> Result<Self, CatalogProviderError> {
        Ok(Self {
            enabled: params.enabled,
            extra: to_json(&params.extra)?,
            id: new_id(params.id),
            interface: params.interface,
            region_id: params.region_id,
            service_id: params.service_id,
            url: params.url,
        })
    }

    fn to_endpoint(&self) -> Result<Endpoint, CatalogProviderError> {
        Ok(Endpoint {
            enabled: self.enabled,
            extra: from_json(&self.extra)?,
            id: self.id.clone(),
            interface: self.interface.clone(),
            region_id: self.region_id.clone(),
            service_id: self.service_id.clone(),
            url: self.url.clone(),
        })
    }
}

impl EndpointGroupRecord {
    fn new(params: EndpointGroupCreate) -> Result<Self, CatalogProviderError> {
        Ok(Self {
            description: params.description,
            filters: to_json(&params.filters)?,
            id: new_id(params.id),
            name: params.name,
        })
    }

    fn to_endpoint_group(&self) -> Result<EndpointGroup, CatalogProviderError> {
        Ok(EndpointGroup {
            description: self.description.clone(),
            filters: from_json(&self.filters)?,
            id: self.id.clone(),
            name: self.name.clone(),
        })
    }
}

/// Key of the association of a project with an endpoint or an endpoint group.
fn assoc_key(project_id: &str, id: &str) -> String {
    format!("{}:{project_id}:{id}", project_id.len())
}

/// Prefix of the keys of the associations of one project.
fn assoc_prefix(project_id: &str) -> String {
    format!("{}:{project_id}:", project_id.len())
}

/// The ID of the endpoint or the endpoint group from an association key.
fn assoc_id(key: &str) -> Option<&str> {
    let (len, rest) = key.split_once(':')?;
    let len: usize = len.parse().ok()?;
    rest.get(len..)?.strip_prefix(':')
}

fn driver<E: std::fmt::Display>(e: E) -> CatalogProviderError {
    CatalogProviderError::Driver(e.to_string())
}

/// The failure of a commit, so that the conflict can be told from the rest.
struct Failure(CatalogProviderError);

impl From<ApiStoreError> for Failure {
    fn from(e: ApiStoreError) -> Self {
        Self(driver(e))
    }
}

/// Commits `mutations`; any conflict is reported with `conflict`.
async fn commit(
    storage: &dyn StorageApi,
    mutations: Vec<Mutation>,
    conflict: impl FnOnce() -> String,
) -> Result<(), CatalogProviderError> {
    require_no_conflict(storage.transaction(mutations).await, || {
        Failure(CatalogProviderError::Conflict(conflict()))
    })
    .map(|_| ())
    .map_err(|Failure(e)| e)
}

/// One record with the metadata it was read with.
type Stored<T> = StoreDataEnvelope<T>;

async fn get_record<T: DeserializeOwned>(
    storage: &dyn StorageApi,
    keyspace: &str,
    id: &str,
) -> Result<Option<Stored<T>>, CatalogProviderError> {
    storage
        .get_by_key(id.as_bytes(), Some(keyspace))
        .await
        .map_err(driver)?
        .map(|envelope| envelope.try_deserialize::<T>())
        .transpose()
        .map_err(driver)
}

/// A mutation that rewrites the record as it is, provided nobody changed it
/// since it was read. Committed with a write that depends on the record, it
/// makes the two conflict, so that a record cannot be removed while another
/// write refers to it.
async fn pin<T: Serialize + DeserializeOwned>(
    storage: &dyn StorageApi,
    keyspace: &str,
    id: &str,
    missing: impl FnOnce() -> CatalogProviderError,
) -> Result<Mutation, CatalogProviderError> {
    let current = get_record::<T>(storage, keyspace, id)
        .await?
        .ok_or_else(missing)?;
    Mutation::set(
        id,
        &current.data,
        current.metadata.new_revision(),
        Some(keyspace),
        Some(current.metadata.revision),
    )
    .map_err(driver)
}

/// The mutation removing the record, provided nobody changed it since it was
/// read. A record that is already gone is removed unconditionally.
async fn remove_read(
    storage: &dyn StorageApi,
    keyspace: &str,
    id: &str,
) -> Result<Mutation, CatalogProviderError> {
    let revision = storage
        .get_by_key(id.as_bytes(), Some(keyspace))
        .await
        .map_err(driver)?
        .map(|envelope| envelope.metadata.revision);
    Ok(Mutation::remove(id, Some(keyspace), revision))
}

async fn list_records<T: DeserializeOwned>(
    storage: &dyn StorageApi,
    keyspace: &str,
) -> Result<Vec<T>, CatalogProviderError> {
    storage
        .prefix(b"", Some(keyspace))
        .await
        .map_err(driver)?
        .into_iter()
        .map(|(_, envelope)| {
            envelope
                .try_deserialize::<T>()
                .map(|e| e.data)
                .map_err(driver)
        })
        .collect()
}

/// Sorts by the ID and cuts the page, with one more than the limit so that the
/// API layer can tell whether a further page exists.
fn paginate<T>(mut items: Vec<T>, id: impl Fn(&T) -> &str, pagination: &ListPagination) -> Vec<T> {
    items.sort_by(|a, b| id(a).cmp(id(b)));
    if let Some(marker) = &pagination.marker {
        if pagination.page_reverse {
            items.retain(|x| id(x) < marker.as_str());
        } else {
            items.retain(|x| id(x) > marker.as_str());
        }
    }
    if let Some(limit) = pagination.limit {
        let limit = usize::try_from(limit.saturating_add(1)).unwrap_or(usize::MAX);
        if pagination.page_reverse {
            if items.len() > limit {
                items = items.split_off(items.len() - limit);
            }
        } else {
            items.truncate(limit);
        }
    }
    items
}

/// The catalogs of the enabled and of the disabled resources.
#[derive(Default)]
struct Snapshot {
    revision: Option<Vec<u64>>,
    /// Indexed by the `enabled` flag as `usize`.
    catalogs: [Option<Arc<CatalogEntries>>; 2],
}

/// Raft catalog backend.
#[derive(Default)]
pub struct RaftBackend {
    snapshot: RwLock<Snapshot>,
}

impl RaftBackend {
    fn storage(state: &ServiceState) -> Result<&dyn StorageApi, CatalogProviderError> {
        state.storage.as_deref().ok_or_else(|| {
            CatalogProviderError::Driver("distributed storage is not available".into())
        })
    }

    async fn pin_service(
        storage: &dyn StorageApi,
        id: &str,
    ) -> Result<Mutation, CatalogProviderError> {
        pin::<ServiceRecord>(storage, SERVICE, id, || {
            CatalogProviderError::ServiceNotFound(id.to_string())
        })
        .await
    }

    async fn pin_region(
        storage: &dyn StorageApi,
        id: &str,
    ) -> Result<Mutation, CatalogProviderError> {
        pin::<RegionRecord>(storage, REGION, id, || {
            CatalogProviderError::RegionNotFound(id.to_string())
        })
        .await
    }

    async fn create_region_impl(
        storage: &dyn StorageApi,
        params: RegionCreate,
    ) -> Result<Region, CatalogProviderError> {
        let record = RegionRecord::new(params)?;
        let mut mutations = Vec::new();
        if let Some(parent) = &record.parent_region_id {
            mutations.push(Self::pin_region(storage, parent).await?);
        }
        mutations.push(
            Mutation::create_if_absent(record.id.clone(), &record, Metadata::new(), Some(REGION))
                .map_err(driver)?,
        );
        commit(storage, mutations, || {
            format!(
                "region {} already exists or was changed concurrently",
                record.id
            )
        })
        .await?;
        record.to_region()
    }

    async fn update_region_impl(
        storage: &dyn StorageApi,
        id: &str,
        update: RegionUpdate,
    ) -> Result<Region, CatalogProviderError> {
        let current = get_record::<RegionRecord>(storage, REGION, id)
            .await?
            .ok_or_else(|| CatalogProviderError::RegionNotFound(id.to_string()))?;
        let mut record = current.data.clone();
        let mut mutations = Vec::new();
        if let Some(description) = update.description {
            record.description = Some(description);
        }
        if let Some(parent) = update.parent_region_id {
            if parent == id {
                return Err(CatalogProviderError::Conflict(format!(
                    "region {id} cannot be its own parent"
                )));
            }
            // No region may be its own ancestor.
            let mut ancestor = Some(parent.clone());
            let mut seen = std::collections::HashSet::new();
            while let Some(current_id) = ancestor {
                if current_id == id {
                    return Err(CatalogProviderError::Conflict(format!(
                        "region {id} cannot be an ancestor of its own parent"
                    )));
                }
                if !seen.insert(current_id.clone()) {
                    break;
                }
                ancestor = get_record::<RegionRecord>(storage, REGION, &current_id)
                    .await?
                    .ok_or_else(|| CatalogProviderError::RegionNotFound(current_id.clone()))?
                    .data
                    .parent_region_id;
            }
            mutations.push(Self::pin_region(storage, &parent).await?);
            record.parent_region_id = Some(parent);
        }
        // `extra` is overwritten wholesale with the supplied value.
        record.extra = to_json(&update.extra)?;
        mutations.push(Self::set_mutation(
            REGION,
            &record.id,
            &record,
            &current.metadata,
        )?);
        commit(storage, mutations, || {
            format!("{id} was changed concurrently")
        })
        .await?;
        record.to_region()
    }

    /// Replaces the record, provided nobody changed it since it was read.
    async fn set<T: Serialize>(
        storage: &dyn StorageApi,
        keyspace: &str,
        id: &str,
        record: &T,
        read: &Metadata,
    ) -> Result<(), CatalogProviderError> {
        commit(
            storage,
            vec![Self::set_mutation(keyspace, id, record, read)?],
            || format!("{id} was changed concurrently"),
        )
        .await
    }

    fn set_mutation<T: Serialize>(
        keyspace: &str,
        id: &str,
        record: &T,
        read: &Metadata,
    ) -> Result<Mutation, CatalogProviderError> {
        Mutation::set(
            id,
            record,
            read.new_revision(),
            Some(keyspace),
            Some(read.revision),
        )
        .map_err(driver)
    }

    async fn delete_region_impl(
        storage: &dyn StorageApi,
        id: &str,
    ) -> Result<(), CatalogProviderError> {
        let in_use = list_records::<EndpointRecord>(storage, ENDPOINT)
            .await?
            .iter()
            .any(|e| e.region_id.as_deref() == Some(id))
            || list_records::<RegionRecord>(storage, REGION)
                .await?
                .iter()
                .any(|r| r.parent_region_id.as_deref() == Some(id));
        if in_use {
            return Err(CatalogProviderError::Conflict(format!(
                "region {id} is still in use by an endpoint or a child region"
            )));
        }
        let remove = remove_read(storage, REGION, id).await?;
        commit(storage, vec![remove], || {
            format!("region {id} was changed concurrently")
        })
        .await
    }

    async fn create_service_impl(
        storage: &dyn StorageApi,
        params: ServiceCreate,
    ) -> Result<Service, CatalogProviderError> {
        let record = ServiceRecord::new(params)?;
        commit(
            storage,
            vec![
                Mutation::create_if_absent(
                    record.id.clone(),
                    &record,
                    Metadata::new(),
                    Some(SERVICE),
                )
                .map_err(driver)?,
            ],
            || format!("service {} already exists", record.id),
        )
        .await?;
        record.to_service()
    }

    async fn update_service_impl(
        storage: &dyn StorageApi,
        id: &str,
        update: ServiceUpdate,
    ) -> Result<Service, CatalogProviderError> {
        let current = get_record::<ServiceRecord>(storage, SERVICE, id)
            .await?
            .ok_or_else(|| CatalogProviderError::ServiceNotFound(id.to_string()))?;
        let mut record = current.data.clone();
        if let Some(enabled) = update.enabled {
            record.enabled = enabled;
        }
        if let Some(typ) = update.r#type {
            record.r#type = Some(typ);
        }
        // `extra` is overwritten wholesale with the supplied value.
        record.extra = to_json(&update.extra)?;
        Self::set(storage, SERVICE, id, &record, &current.metadata).await?;
        record.to_service()
    }

    async fn delete_service_impl(
        storage: &dyn StorageApi,
        id: &str,
    ) -> Result<(), CatalogProviderError> {
        if list_records::<EndpointRecord>(storage, ENDPOINT)
            .await?
            .iter()
            .any(|e| e.service_id == id)
        {
            return Err(CatalogProviderError::Conflict(format!(
                "service {id} still has endpoints"
            )));
        }
        let remove = remove_read(storage, SERVICE, id).await?;
        commit(storage, vec![remove], || {
            format!("service {id} was changed concurrently")
        })
        .await
    }

    async fn create_endpoint_impl(
        storage: &dyn StorageApi,
        params: EndpointCreate,
    ) -> Result<Endpoint, CatalogProviderError> {
        let record = EndpointRecord::new(params)?;
        let mut mutations = vec![Self::pin_service(storage, &record.service_id).await?];
        if let Some(region) = &record.region_id {
            mutations.push(Self::pin_region(storage, region).await?);
        }
        mutations.push(
            Mutation::create_if_absent(record.id.clone(), &record, Metadata::new(), Some(ENDPOINT))
                .map_err(driver)?,
        );
        commit(storage, mutations, || {
            format!(
                "endpoint {} already exists or was changed concurrently",
                record.id
            )
        })
        .await?;
        record.to_endpoint()
    }

    async fn update_endpoint_impl(
        storage: &dyn StorageApi,
        id: &str,
        update: EndpointUpdate,
    ) -> Result<Endpoint, CatalogProviderError> {
        let current = get_record::<EndpointRecord>(storage, ENDPOINT, id)
            .await?
            .ok_or_else(|| CatalogProviderError::EndpointNotFound(id.to_string()))?;
        let mut record = current.data.clone();
        let mut mutations = Vec::new();
        if let Some(enabled) = update.enabled {
            record.enabled = enabled;
        }
        if let Some(interface) = update.interface {
            record.interface = interface;
        }
        if let Some(region_id) = update.region_id {
            mutations.push(Self::pin_region(storage, &region_id).await?);
            record.region_id = Some(region_id);
        }
        if let Some(service_id) = update.service_id {
            mutations.push(Self::pin_service(storage, &service_id).await?);
            record.service_id = service_id;
        }
        if let Some(url) = update.url {
            record.url = url;
        }
        // `extra` is overwritten wholesale with the supplied value.
        record.extra = to_json(&update.extra)?;
        mutations.push(Self::set_mutation(
            ENDPOINT,
            id,
            &record,
            &current.metadata,
        )?);
        commit(storage, mutations, || {
            format!("{id} was changed concurrently")
        })
        .await?;
        record.to_endpoint()
    }

    /// The keys of the associations that refer to `id` in `keyspace`.
    ///
    /// Scans the whole association keyspace, as the ID is not a key prefix.
    /// Fine for the occasional delete; a reverse index would be needed for
    /// very many associations.
    async fn associations_of(
        storage: &dyn StorageApi,
        keyspace: &str,
        id: &str,
    ) -> Result<Vec<String>, CatalogProviderError> {
        Ok(storage
            .prefix(b"", Some(keyspace))
            .await
            .map_err(driver)?
            .into_iter()
            .map(|(key, _)| key)
            .filter(|key| assoc_id(key) == Some(id))
            .collect())
    }

    async fn delete_endpoint_impl(
        storage: &dyn StorageApi,
        id: &str,
    ) -> Result<(), CatalogProviderError> {
        let mut mutations = vec![remove_read(storage, ENDPOINT, id).await?];
        // The associations of the endpoint go with it. A concurrent
        // association pins the endpoint, so it conflicts with the removal.
        for key in Self::associations_of(storage, PROJECT_ENDPOINT, id).await? {
            mutations.push(Mutation::remove(key, Some(PROJECT_ENDPOINT), None));
        }
        commit(storage, mutations, || {
            format!("endpoint {id} was changed concurrently")
        })
        .await
    }

    async fn create_endpoint_group_impl(
        storage: &dyn StorageApi,
        params: EndpointGroupCreate,
    ) -> Result<EndpointGroup, CatalogProviderError> {
        let record = EndpointGroupRecord::new(params)?;
        commit(
            storage,
            vec![
                Mutation::create_if_absent(
                    record.id.clone(),
                    &record,
                    Metadata::new(),
                    Some(ENDPOINT_GROUP),
                )
                .map_err(driver)?,
            ],
            || format!("endpoint group {} already exists", record.id),
        )
        .await?;
        record.to_endpoint_group()
    }

    async fn update_endpoint_group_impl(
        storage: &dyn StorageApi,
        id: &str,
        update: EndpointGroupUpdate,
    ) -> Result<EndpointGroup, CatalogProviderError> {
        let current = get_record::<EndpointGroupRecord>(storage, ENDPOINT_GROUP, id)
            .await?
            .ok_or_else(|| CatalogProviderError::EndpointGroupNotFound(id.to_string()))?;
        let mut record = current.data.clone();
        if let Some(name) = update.name {
            record.name = name;
        }
        if let Some(description) = update.description {
            record.description = Some(description);
        }
        if let Some(filters) = update.filters {
            record.filters = to_json(&filters)?;
        }
        Self::set(storage, ENDPOINT_GROUP, id, &record, &current.metadata).await?;
        record.to_endpoint_group()
    }

    async fn delete_endpoint_group_impl(
        storage: &dyn StorageApi,
        id: &str,
    ) -> Result<(), CatalogProviderError> {
        let mut mutations = vec![remove_read(storage, ENDPOINT_GROUP, id).await?];
        for key in Self::associations_of(storage, PROJECT_ENDPOINT_GROUP, id).await? {
            mutations.push(Mutation::remove(key, Some(PROJECT_ENDPOINT_GROUP), None));
        }
        commit(storage, mutations, || {
            format!("endpoint group {id} was changed concurrently")
        })
        .await
    }

    /// Associates the project with the target, which is pinned so that it
    /// cannot be removed concurrently.
    async fn associate(
        storage: &dyn StorageApi,
        keyspace: &str,
        project_id: &str,
        id: &str,
        pin: Mutation,
    ) -> Result<(), CatalogProviderError> {
        // Setting replaces, so associating twice is harmless.
        commit(
            storage,
            vec![
                pin,
                Mutation::set(
                    assoc_key(project_id, id),
                    (),
                    Metadata::new(),
                    Some(keyspace),
                    None,
                )
                .map_err(driver)?,
            ],
            || format!("{id} was changed concurrently"),
        )
        .await
    }

    async fn dissociate(
        storage: &dyn StorageApi,
        keyspace: &str,
        project_id: &str,
        id: &str,
    ) -> Result<(), CatalogProviderError> {
        commit(
            storage,
            vec![Mutation::remove(
                assoc_key(project_id, id),
                Some(keyspace),
                None,
            )],
            || format!("association of {id} was changed concurrently"),
        )
        .await
    }

    async fn is_associated(
        storage: &dyn StorageApi,
        keyspace: &str,
        project_id: &str,
        id: &str,
    ) -> Result<bool, CatalogProviderError> {
        storage
            .contains_key(assoc_key(project_id, id).as_bytes(), Some(keyspace))
            .await
            .map_err(driver)
    }

    /// The records a project is associated with, from `keyspace`. An
    /// association whose target is gone is skipped.
    async fn associated<T: DeserializeOwned>(
        storage: &dyn StorageApi,
        association_keyspace: &str,
        keyspace: &str,
        project_id: &str,
    ) -> Result<Vec<T>, CatalogProviderError> {
        let mut res = Vec::new();
        for (key, _) in storage
            .prefix(
                assoc_prefix(project_id).as_bytes(),
                Some(association_keyspace),
            )
            .await
            .map_err(driver)?
        {
            if let Some(id) = assoc_id(&key)
                && let Some(record) = get_record::<T>(storage, keyspace, id).await?
            {
                res.push(record.data);
            }
        }
        Ok(res)
    }

    async fn list_endpoints_impl(
        storage: &dyn StorageApi,
        params: &EndpointListParameters,
    ) -> Result<Vec<Endpoint>, CatalogProviderError> {
        let mut records = list_records::<EndpointRecord>(storage, ENDPOINT).await?;
        records.retain(|e| {
            params.interface.as_ref().is_none_or(|v| *v == e.interface)
                && params
                    .service_id
                    .as_ref()
                    .is_none_or(|v| *v == e.service_id)
                && params
                    .region_id
                    .as_ref()
                    .is_none_or(|v| Some(v) == e.region_id.as_ref())
        });
        paginate(records, |e| &e.id, &params.pagination)
            .iter()
            .map(EndpointRecord::to_endpoint)
            .collect()
    }

    async fn list_services_impl(
        storage: &dyn StorageApi,
        params: &ServiceListParameters,
    ) -> Result<Vec<Service>, CatalogProviderError> {
        let mut records = list_records::<ServiceRecord>(storage, SERVICE).await?;
        records.retain(|s| params.r#type.is_none() || params.r#type == s.r#type);
        let mut services = records
            .iter()
            .map(ServiceRecord::to_service)
            .collect::<Result<Vec<_>, _>>()?;
        // The name is kept in the `extra` properties.
        if let Some(name) = &params.name {
            services.retain(|service| service.name().as_deref() == Some(name.as_str()));
        }
        Ok(paginate(services, |s| &s.id, &params.pagination))
    }

    async fn list_regions_impl(
        storage: &dyn StorageApi,
        params: &RegionListParameters,
    ) -> Result<Vec<Region>, CatalogProviderError> {
        let mut records = list_records::<RegionRecord>(storage, REGION).await?;
        records.retain(|r| {
            params
                .parent_region_id
                .as_ref()
                .is_none_or(|v| Some(v) == r.parent_region_id.as_ref())
        });
        paginate(records, |r| &r.id, &params.pagination)
            .iter()
            .map(RegionRecord::to_region)
            .collect()
    }

    async fn list_endpoint_groups_impl(
        storage: &dyn StorageApi,
        params: &EndpointGroupListParameters,
    ) -> Result<Vec<EndpointGroup>, CatalogProviderError> {
        let mut records = list_records::<EndpointGroupRecord>(storage, ENDPOINT_GROUP).await?;
        records.retain(|g| params.name.as_ref().is_none_or(|v| *v == g.name));
        records.sort_by(|a, b| a.id.cmp(&b.id));
        records
            .iter()
            .map(EndpointGroupRecord::to_endpoint_group)
            .collect()
    }

    /// The services with their endpoints; both enabled or both not.
    async fn load_catalog(
        storage: &dyn StorageApi,
        enabled: bool,
    ) -> Result<CatalogEntries, CatalogProviderError> {
        let mut endpoints: BTreeMap<String, Vec<EndpointRecord>> = BTreeMap::new();
        for endpoint in list_records::<EndpointRecord>(storage, ENDPOINT).await? {
            if endpoint.enabled == enabled {
                endpoints
                    .entry(endpoint.service_id.clone())
                    .or_default()
                    .push(endpoint);
            }
        }
        let mut services = list_records::<ServiceRecord>(storage, SERVICE).await?;
        services.retain(|s| s.enabled == enabled);
        services.sort_by(|a, b| a.id.cmp(&b.id));
        let mut catalog = Vec::new();
        for service in &services {
            let mut records = endpoints.remove(&service.id).unwrap_or_default();
            // As with SQL, a service without endpoints is not listed.
            if records.is_empty() {
                continue;
            }
            records.sort_by(|a, b| a.id.cmp(&b.id));
            catalog.push((
                service.to_service()?,
                records
                    .iter()
                    .map(EndpointRecord::to_endpoint)
                    .collect::<Result<_, _>>()?,
            ));
        }
        Ok(catalog)
    }

    /// The catalog, from memory when neither the services nor the endpoints
    /// changed.
    async fn catalog(
        &self,
        storage: &dyn StorageApi,
        enabled: bool,
    ) -> Result<Arc<CatalogEntries>, CatalogProviderError> {
        // Always linearizable: a change of the catalog must be honoured by the
        // next read.
        let revision = storage
            .keyspace_revisions(&[SERVICE, ENDPOINT], ReadConsistency::Linearizable)
            .await
            .map_err(driver)?;
        let slot = usize::from(enabled);
        if let Some(revision) = &revision
            && let snapshot = self.snapshot.read().unwrap_or_else(|p| p.into_inner())
            && snapshot.revision.as_ref() == Some(revision)
            && let Some(catalog) = &snapshot.catalogs[slot]
        {
            return Ok(catalog.clone());
        }
        let catalog = Arc::new(Self::load_catalog(storage, enabled).await?);
        if let Some(revision) = revision {
            // The revisions were read before the records, so a write in
            // between only makes the next call reload.
            let mut snapshot = self.snapshot.write().unwrap_or_else(|p| p.into_inner());
            if snapshot.revision.as_ref() != Some(&revision) {
                *snapshot = Snapshot {
                    revision: Some(revision),
                    catalogs: Default::default(),
                };
            }
            snapshot.catalogs[slot] = Some(catalog.clone());
        }
        Ok(catalog)
    }
}

#[async_trait]
impl CatalogBackend for RaftBackend {
    #[tracing::instrument(name = "driver.raft.catalog.add_endpoint_to_project", level = "debug", skip_all, fields(project_id = %project_id, endpoint_id = %endpoint_id))]
    async fn add_endpoint_to_project<'a>(
        &self,
        state: &ServiceState,
        project_id: &'a str,
        endpoint_id: &'a str,
    ) -> Result<(), CatalogProviderError> {
        let storage = Self::storage(state)?;
        let pin = pin::<EndpointRecord>(storage, ENDPOINT, endpoint_id, || {
            CatalogProviderError::EndpointNotFound(endpoint_id.to_string())
        })
        .await?;
        Self::associate(storage, PROJECT_ENDPOINT, project_id, endpoint_id, pin).await
    }

    #[tracing::instrument(name = "driver.raft.catalog.add_endpoint_group_to_project", level = "debug", skip_all, fields(project_id = %project_id, endpoint_group_id = %endpoint_group_id))]
    async fn add_endpoint_group_to_project<'a>(
        &self,
        state: &ServiceState,
        project_id: &'a str,
        endpoint_group_id: &'a str,
    ) -> Result<(), CatalogProviderError> {
        let storage = Self::storage(state)?;
        let pin = pin::<EndpointGroupRecord>(storage, ENDPOINT_GROUP, endpoint_group_id, || {
            CatalogProviderError::EndpointGroupNotFound(endpoint_group_id.to_string())
        })
        .await?;
        Self::associate(
            storage,
            PROJECT_ENDPOINT_GROUP,
            project_id,
            endpoint_group_id,
            pin,
        )
        .await
    }

    #[tracing::instrument(name = "driver.raft.catalog.check_endpoint_in_project", level = "debug", skip_all, fields(project_id = %project_id, endpoint_id = %endpoint_id))]
    async fn check_endpoint_in_project<'a>(
        &self,
        state: &ServiceState,
        project_id: &'a str,
        endpoint_id: &'a str,
    ) -> Result<bool, CatalogProviderError> {
        Self::is_associated(
            Self::storage(state)?,
            PROJECT_ENDPOINT,
            project_id,
            endpoint_id,
        )
        .await
    }

    #[tracing::instrument(name = "driver.raft.catalog.check_endpoint_group_in_project", level = "debug", skip_all, fields(project_id = %project_id, endpoint_group_id = %endpoint_group_id))]
    async fn check_endpoint_group_in_project<'a>(
        &self,
        state: &ServiceState,
        project_id: &'a str,
        endpoint_group_id: &'a str,
    ) -> Result<bool, CatalogProviderError> {
        Self::is_associated(
            Self::storage(state)?,
            PROJECT_ENDPOINT_GROUP,
            project_id,
            endpoint_group_id,
        )
        .await
    }

    #[tracing::instrument(
        name = "driver.raft.catalog.create_endpoint",
        level = "debug",
        skip_all
    )]
    async fn create_endpoint(
        &self,
        state: &ServiceState,
        endpoint: EndpointCreate,
    ) -> Result<Endpoint, CatalogProviderError> {
        Self::create_endpoint_impl(Self::storage(state)?, endpoint).await
    }

    #[tracing::instrument(
        name = "driver.raft.catalog.create_endpoint_group",
        level = "debug",
        skip_all
    )]
    async fn create_endpoint_group(
        &self,
        state: &ServiceState,
        endpoint_group: EndpointGroupCreate,
    ) -> Result<EndpointGroup, CatalogProviderError> {
        Self::create_endpoint_group_impl(Self::storage(state)?, endpoint_group).await
    }

    #[tracing::instrument(name = "driver.raft.catalog.create_region", level = "debug", skip_all)]
    async fn create_region(
        &self,
        state: &ServiceState,
        region: RegionCreate,
    ) -> Result<Region, CatalogProviderError> {
        Self::create_region_impl(Self::storage(state)?, region).await
    }

    #[tracing::instrument(name = "driver.raft.catalog.create_service", level = "debug", skip_all)]
    async fn create_service(
        &self,
        state: &ServiceState,
        service: ServiceCreate,
    ) -> Result<Service, CatalogProviderError> {
        Self::create_service_impl(Self::storage(state)?, service).await
    }

    #[tracing::instrument(name = "driver.raft.catalog.delete_endpoint", level = "debug", skip_all, fields(id = %id))]
    async fn delete_endpoint<'a>(
        &self,
        state: &ServiceState,
        id: &'a str,
    ) -> Result<(), CatalogProviderError> {
        Self::delete_endpoint_impl(Self::storage(state)?, id).await
    }

    #[tracing::instrument(name = "driver.raft.catalog.delete_endpoint_group", level = "debug", skip_all, fields(id = %id))]
    async fn delete_endpoint_group<'a>(
        &self,
        state: &ServiceState,
        id: &'a str,
    ) -> Result<(), CatalogProviderError> {
        Self::delete_endpoint_group_impl(Self::storage(state)?, id).await
    }

    #[tracing::instrument(name = "driver.raft.catalog.delete_region", level = "debug", skip_all, fields(id = %id))]
    async fn delete_region<'a>(
        &self,
        state: &ServiceState,
        id: &'a str,
    ) -> Result<(), CatalogProviderError> {
        Self::delete_region_impl(Self::storage(state)?, id).await
    }

    #[tracing::instrument(name = "driver.raft.catalog.delete_service", level = "debug", skip_all, fields(id = %id))]
    async fn delete_service<'a>(
        &self,
        state: &ServiceState,
        id: &'a str,
    ) -> Result<(), CatalogProviderError> {
        Self::delete_service_impl(Self::storage(state)?, id).await
    }

    #[tracing::instrument(name = "driver.raft.catalog.get_catalog", level = "debug", skip_all)]
    async fn get_catalog(
        &self,
        state: &ServiceState,
        enabled: bool,
    ) -> Result<Arc<CatalogEntries>, CatalogProviderError> {
        self.catalog(Self::storage(state)?, enabled).await
    }

    #[tracing::instrument(name = "driver.raft.catalog.get_endpoint", level = "debug", skip_all, fields(id = %id))]
    async fn get_endpoint<'a>(
        &self,
        state: &ServiceState,
        id: &'a str,
    ) -> Result<Option<Endpoint>, CatalogProviderError> {
        get_record::<EndpointRecord>(Self::storage(state)?, ENDPOINT, id)
            .await?
            .map(|record| record.data.to_endpoint())
            .transpose()
    }

    #[tracing::instrument(name = "driver.raft.catalog.get_endpoint_group", level = "debug", skip_all, fields(id = %id))]
    async fn get_endpoint_group<'a>(
        &self,
        state: &ServiceState,
        id: &'a str,
    ) -> Result<Option<EndpointGroup>, CatalogProviderError> {
        get_record::<EndpointGroupRecord>(Self::storage(state)?, ENDPOINT_GROUP, id)
            .await?
            .map(|record| record.data.to_endpoint_group())
            .transpose()
    }

    #[tracing::instrument(name = "driver.raft.catalog.get_region", level = "debug", skip_all, fields(id = %id))]
    async fn get_region<'a>(
        &self,
        state: &ServiceState,
        id: &'a str,
    ) -> Result<Option<Region>, CatalogProviderError> {
        get_record::<RegionRecord>(Self::storage(state)?, REGION, id)
            .await?
            .map(|record| record.data.to_region())
            .transpose()
    }

    #[tracing::instrument(name = "driver.raft.catalog.get_service", level = "debug", skip_all, fields(id = %id))]
    async fn get_service<'a>(
        &self,
        state: &ServiceState,
        id: &'a str,
    ) -> Result<Option<Service>, CatalogProviderError> {
        get_record::<ServiceRecord>(Self::storage(state)?, SERVICE, id)
            .await?
            .map(|record| record.data.to_service())
            .transpose()
    }

    #[tracing::instrument(name = "driver.raft.catalog.list_endpoints", level = "debug", skip_all, fields(params = ?params))]
    async fn list_endpoints(
        &self,
        state: &ServiceState,
        params: &EndpointListParameters,
    ) -> Result<Vec<Endpoint>, CatalogProviderError> {
        Self::list_endpoints_impl(Self::storage(state)?, params).await
    }

    #[tracing::instrument(name = "driver.raft.catalog.list_endpoint_groups", level = "debug", skip_all, fields(params = ?params))]
    async fn list_endpoint_groups(
        &self,
        state: &ServiceState,
        params: &EndpointGroupListParameters,
    ) -> Result<Vec<EndpointGroup>, CatalogProviderError> {
        Self::list_endpoint_groups_impl(Self::storage(state)?, params).await
    }

    #[tracing::instrument(name = "driver.raft.catalog.list_project_endpoints", level = "debug", skip_all, fields(project_id = %project_id))]
    async fn list_project_endpoints<'a>(
        &self,
        state: &ServiceState,
        project_id: &'a str,
    ) -> Result<Vec<Endpoint>, CatalogProviderError> {
        Self::associated::<EndpointRecord>(
            Self::storage(state)?,
            PROJECT_ENDPOINT,
            ENDPOINT,
            project_id,
        )
        .await?
        .iter()
        .map(EndpointRecord::to_endpoint)
        .collect()
    }

    #[tracing::instrument(name = "driver.raft.catalog.list_project_endpoint_groups", level = "debug", skip_all, fields(project_id = %project_id))]
    async fn list_project_endpoint_groups<'a>(
        &self,
        state: &ServiceState,
        project_id: &'a str,
    ) -> Result<Vec<EndpointGroup>, CatalogProviderError> {
        Self::associated::<EndpointGroupRecord>(
            Self::storage(state)?,
            PROJECT_ENDPOINT_GROUP,
            ENDPOINT_GROUP,
            project_id,
        )
        .await?
        .iter()
        .map(EndpointGroupRecord::to_endpoint_group)
        .collect()
    }

    #[tracing::instrument(name = "driver.raft.catalog.list_regions", level = "debug", skip_all, fields(params = ?params))]
    async fn list_regions(
        &self,
        state: &ServiceState,
        params: &RegionListParameters,
    ) -> Result<Vec<Region>, CatalogProviderError> {
        Self::list_regions_impl(Self::storage(state)?, params).await
    }

    #[tracing::instrument(name = "driver.raft.catalog.list_services", level = "debug", skip_all, fields(params = ?params))]
    async fn list_services(
        &self,
        state: &ServiceState,
        params: &ServiceListParameters,
    ) -> Result<Vec<Service>, CatalogProviderError> {
        Self::list_services_impl(Self::storage(state)?, params).await
    }

    #[tracing::instrument(name = "driver.raft.catalog.remove_endpoint_from_project", level = "debug", skip_all, fields(project_id = %project_id, endpoint_id = %endpoint_id))]
    async fn remove_endpoint_from_project<'a>(
        &self,
        state: &ServiceState,
        project_id: &'a str,
        endpoint_id: &'a str,
    ) -> Result<(), CatalogProviderError> {
        Self::dissociate(
            Self::storage(state)?,
            PROJECT_ENDPOINT,
            project_id,
            endpoint_id,
        )
        .await
    }

    #[tracing::instrument(name = "driver.raft.catalog.remove_endpoint_group_from_project", level = "debug", skip_all, fields(project_id = %project_id, endpoint_group_id = %endpoint_group_id))]
    async fn remove_endpoint_group_from_project<'a>(
        &self,
        state: &ServiceState,
        project_id: &'a str,
        endpoint_group_id: &'a str,
    ) -> Result<(), CatalogProviderError> {
        Self::dissociate(
            Self::storage(state)?,
            PROJECT_ENDPOINT_GROUP,
            project_id,
            endpoint_group_id,
        )
        .await
    }

    #[tracing::instrument(name = "driver.raft.catalog.update_endpoint", level = "debug", skip_all, fields(id = %id))]
    async fn update_endpoint<'a>(
        &self,
        state: &ServiceState,
        id: &'a str,
        endpoint: EndpointUpdate,
    ) -> Result<Endpoint, CatalogProviderError> {
        Self::update_endpoint_impl(Self::storage(state)?, id, endpoint).await
    }

    #[tracing::instrument(name = "driver.raft.catalog.update_endpoint_group", level = "debug", skip_all, fields(id = %id))]
    async fn update_endpoint_group<'a>(
        &self,
        state: &ServiceState,
        id: &'a str,
        endpoint_group: EndpointGroupUpdate,
    ) -> Result<EndpointGroup, CatalogProviderError> {
        Self::update_endpoint_group_impl(Self::storage(state)?, id, endpoint_group).await
    }

    #[tracing::instrument(name = "driver.raft.catalog.update_region", level = "debug", skip_all, fields(id = %id))]
    async fn update_region<'a>(
        &self,
        state: &ServiceState,
        id: &'a str,
        region: RegionUpdate,
    ) -> Result<Region, CatalogProviderError> {
        Self::update_region_impl(Self::storage(state)?, id, region).await
    }

    #[tracing::instrument(name = "driver.raft.catalog.update_service", level = "debug", skip_all, fields(id = %id))]
    async fn update_service<'a>(
        &self,
        state: &ServiceState,
        id: &'a str,
        service: ServiceUpdate,
    ) -> Result<Service, CatalogProviderError> {
        Self::update_service_impl(Self::storage(state)?, id, service).await
    }
}

/// Linkage anchor — see ADR-0018. Referenced by the `keystone` crate's
/// `build.rs`-generated `_ANCHORS` static so the linker extracts `.rlib`
/// members, keeping `inventory::submit!` sections visible at runtime.
#[allow(dead_code)]
pub fn anchor() {}

inventory::submit! {
    BackendRegistration::<dyn CatalogBackend> {
        name: "raft",
        selected: |_| true,
        build: |_cfg| Box::pin(async {
            Ok(Arc::new(RaftBackend::default()) as Arc<dyn CatalogBackend>)
        }),
    }
}

#[cfg(test)]
mod tests;
