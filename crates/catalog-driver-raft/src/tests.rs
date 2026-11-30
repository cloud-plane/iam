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

// The mock keeps one metadata map for all keyspaces, so the IDs of the tests
// differ between the resource kinds.

use openstack_keystone_distributed_storage::mock::MockStorage;
use serde_json::json;

use super::*;

fn region(id: &str, parent: Option<&str>) -> RegionCreate {
    RegionCreate {
        id: Some(id.into()),
        parent_region_id: parent.map(Into::into),
        ..Default::default()
    }
}

fn service(id: &str, enabled: bool) -> ServiceCreate {
    ServiceCreate {
        id: Some(id.into()),
        enabled,
        r#type: Some("compute".into()),
        ..Default::default()
    }
}

fn endpoint(id: &str, service_id: &str, region_id: Option<&str>) -> EndpointCreate {
    EndpointCreate {
        id: Some(id.into()),
        enabled: true,
        interface: "public".into(),
        region_id: region_id.map(Into::into),
        service_id: service_id.into(),
        url: format!("https://{id}.example.com"),
        ..Default::default()
    }
}

fn group(id: &str, name: &str) -> EndpointGroupCreate {
    EndpointGroupCreate {
        id: Some(id.into()),
        name: name.into(),
        filters: HashMap::from([("interface".into(), json!("public"))]),
        ..Default::default()
    }
}

fn is_conflict<T: std::fmt::Debug>(res: Result<T, CatalogProviderError>) -> bool {
    matches!(res, Err(CatalogProviderError::Conflict(_)))
}

#[tokio::test]
async fn region_parent_cycle_is_refused() {
    let storage = MockStorage::default();
    RaftBackend::create_region_impl(&storage, region("a", None))
        .await
        .unwrap();
    RaftBackend::create_region_impl(&storage, region("b", Some("a")))
        .await
        .unwrap();
    let res = RaftBackend::update_region_impl(
        &storage,
        "a",
        RegionUpdate {
            parent_region_id: Some("b".into()),
            ..Default::default()
        },
    )
    .await;
    assert!(
        matches!(res, Err(CatalogProviderError::Conflict(_))),
        "{res:?}"
    );
}

#[tokio::test]
async fn region_lifecycle() {
    let storage = MockStorage::default();
    RaftBackend::create_region_impl(&storage, region("reg1", None))
        .await
        .unwrap();
    let child = RaftBackend::create_region_impl(
        &storage,
        RegionCreate {
            description: Some("child".into()),
            extra: HashMap::from([("k".into(), json!(1))]),
            ..region("reg2", Some("reg1"))
        },
    )
    .await
    .unwrap();
    assert_eq!(child.parent_region_id.as_deref(), Some("reg1"));
    assert_eq!(child.description.as_deref(), Some("child"));
    assert_eq!(child.extra["k"], json!(1));

    assert!(is_conflict(
        RaftBackend::create_region_impl(&storage, region("reg1", None)).await
    ));
    assert!(matches!(
        RaftBackend::create_region_impl(&storage, region("reg3", Some("nope"))).await,
        Err(CatalogProviderError::RegionNotFound(id)) if id == "nope"
    ));

    // `extra` is replaced wholesale, the other fields only when given.
    let updated = RaftBackend::update_region_impl(
        &storage,
        "reg2",
        RegionUpdate {
            description: Some("new".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(updated.description.as_deref(), Some("new"));
    assert_eq!(updated.parent_region_id.as_deref(), Some("reg1"));
    assert!(updated.extra.is_empty());
    assert!(is_conflict(
        RaftBackend::update_region_impl(
            &storage,
            "reg2",
            RegionUpdate {
                parent_region_id: Some("reg2".into()),
                ..Default::default()
            }
        )
        .await
    ));
    assert!(matches!(
        RaftBackend::update_region_impl(&storage, "nope", RegionUpdate::default()).await,
        Err(CatalogProviderError::RegionNotFound(_))
    ));

    // A parent with a child cannot go.
    assert!(is_conflict(
        RaftBackend::delete_region_impl(&storage, "reg1").await
    ));
    RaftBackend::delete_region_impl(&storage, "reg2")
        .await
        .unwrap();
    RaftBackend::delete_region_impl(&storage, "reg1")
        .await
        .unwrap();
    assert!(
        get_record::<RegionRecord>(&storage, REGION, "reg1")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn an_empty_region_description_reads_as_none() {
    let storage = MockStorage::default();
    let created = RaftBackend::create_region_impl(
        &storage,
        RegionCreate {
            description: Some(String::new()),
            ..region("reg1", None)
        },
    )
    .await
    .unwrap();
    assert_eq!(created.description, None);
}

#[tokio::test]
async fn service_lifecycle() {
    let storage = MockStorage::default();
    let created = RaftBackend::create_service_impl(
        &storage,
        ServiceCreate {
            extra: HashMap::from([("name".into(), json!("nova"))]),
            ..service("svc1", true)
        },
    )
    .await
    .unwrap();
    assert_eq!(created.name().as_deref(), Some("nova"));
    assert!(is_conflict(
        RaftBackend::create_service_impl(&storage, service("svc1", true)).await
    ));
    // The ID is generated when absent.
    let generated = RaftBackend::create_service_impl(&storage, ServiceCreate::default())
        .await
        .unwrap();
    assert_eq!(generated.id.len(), 32);

    let updated = RaftBackend::update_service_impl(
        &storage,
        "svc1",
        ServiceUpdate {
            enabled: Some(false),
            r#type: Some("volume".into()),
            extra: HashMap::new(),
        },
    )
    .await
    .unwrap();
    assert!(!updated.enabled);
    assert_eq!(updated.r#type.as_deref(), Some("volume"));
    assert!(updated.name().is_none());
    assert!(matches!(
        RaftBackend::update_service_impl(&storage, "nope", ServiceUpdate::default()).await,
        Err(CatalogProviderError::ServiceNotFound(_))
    ));

    RaftBackend::delete_service_impl(&storage, "svc1")
        .await
        .unwrap();
    RaftBackend::delete_service_impl(&storage, "svc1")
        .await
        .unwrap();
}

#[tokio::test]
async fn endpoint_lifecycle_and_references() {
    let storage = MockStorage::default();
    RaftBackend::create_region_impl(&storage, region("reg1", None))
        .await
        .unwrap();
    RaftBackend::create_service_impl(&storage, service("svc1", true))
        .await
        .unwrap();
    RaftBackend::create_service_impl(&storage, service("svc2", true))
        .await
        .unwrap();

    assert!(matches!(
        RaftBackend::create_endpoint_impl(&storage, endpoint("ep1", "nope", None)).await,
        Err(CatalogProviderError::ServiceNotFound(_))
    ));
    assert!(matches!(
        RaftBackend::create_endpoint_impl(&storage, endpoint("ep1", "svc1", Some("nope"))).await,
        Err(CatalogProviderError::RegionNotFound(_))
    ));
    let created =
        RaftBackend::create_endpoint_impl(&storage, endpoint("ep1", "svc1", Some("reg1")))
            .await
            .unwrap();
    assert_eq!(created.url, "https://ep1.example.com");
    assert!(is_conflict(
        RaftBackend::create_endpoint_impl(&storage, endpoint("ep1", "svc1", None)).await
    ));

    // What is in use cannot be deleted.
    assert!(is_conflict(
        RaftBackend::delete_service_impl(&storage, "svc1").await
    ));
    assert!(is_conflict(
        RaftBackend::delete_region_impl(&storage, "reg1").await
    ));
    RaftBackend::delete_service_impl(&storage, "svc2")
        .await
        .unwrap();

    let updated = RaftBackend::update_endpoint_impl(
        &storage,
        "ep1",
        EndpointUpdate {
            enabled: Some(false),
            interface: Some("admin".into()),
            url: Some("https://new".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(!updated.enabled);
    assert_eq!(updated.interface, "admin");
    assert_eq!(updated.url, "https://new");
    assert_eq!(updated.service_id, "svc1");
    assert_eq!(updated.region_id.as_deref(), Some("reg1"));
    assert!(matches!(
        RaftBackend::update_endpoint_impl(
            &storage,
            "ep1",
            EndpointUpdate {
                service_id: Some("nope".into()),
                ..Default::default()
            }
        )
        .await,
        Err(CatalogProviderError::ServiceNotFound(_))
    ));
    assert!(matches!(
        RaftBackend::update_endpoint_impl(&storage, "nope", EndpointUpdate::default()).await,
        Err(CatalogProviderError::EndpointNotFound(_))
    ));

    RaftBackend::delete_endpoint_impl(&storage, "ep1")
        .await
        .unwrap();
    RaftBackend::delete_service_impl(&storage, "svc1")
        .await
        .unwrap();
    RaftBackend::delete_region_impl(&storage, "reg1")
        .await
        .unwrap();
}

#[tokio::test]
async fn endpoint_group_lifecycle() {
    let storage = MockStorage::default();
    let created = RaftBackend::create_endpoint_group_impl(&storage, group("grp1", "g"))
        .await
        .unwrap();
    assert_eq!(created.filters["interface"], json!("public"));
    assert!(is_conflict(
        RaftBackend::create_endpoint_group_impl(&storage, group("grp1", "other")).await
    ));

    let updated = RaftBackend::update_endpoint_group_impl(
        &storage,
        "grp1",
        EndpointGroupUpdate {
            name: Some("renamed".into()),
            description: Some("d".into()),
            filters: Some(HashMap::from([("region_id".into(), json!("r"))])),
        },
    )
    .await
    .unwrap();
    assert_eq!(updated.name, "renamed");
    assert_eq!(updated.description.as_deref(), Some("d"));
    assert_eq!(updated.filters.len(), 1);
    assert!(updated.filters.contains_key("region_id"));

    // Absent fields stay.
    let updated =
        RaftBackend::update_endpoint_group_impl(&storage, "grp1", EndpointGroupUpdate::default())
            .await
            .unwrap();
    assert_eq!(updated.name, "renamed");
    assert_eq!(updated.filters.len(), 1);

    assert!(matches!(
        RaftBackend::update_endpoint_group_impl(&storage, "nope", Default::default()).await,
        Err(CatalogProviderError::EndpointGroupNotFound(_))
    ));
    RaftBackend::delete_endpoint_group_impl(&storage, "grp1")
        .await
        .unwrap();
    assert!(
        get_record::<EndpointGroupRecord>(&storage, ENDPOINT_GROUP, "grp1")
            .await
            .unwrap()
            .is_none()
    );
}

async fn pin_endpoint(storage: &MockStorage, id: &str) -> Mutation {
    pin::<EndpointRecord>(storage, ENDPOINT, id, || {
        CatalogProviderError::EndpointNotFound(id.into())
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn project_associations() {
    let storage = MockStorage::default();
    RaftBackend::create_service_impl(&storage, service("svc1", true))
        .await
        .unwrap();
    RaftBackend::create_endpoint_impl(&storage, endpoint("ep1", "svc1", None))
        .await
        .unwrap();
    RaftBackend::create_endpoint_impl(&storage, endpoint("ep2", "svc1", None))
        .await
        .unwrap();
    RaftBackend::create_endpoint_group_impl(&storage, group("grp1", "g"))
        .await
        .unwrap();

    for (project, ep) in [("p1", "ep1"), ("p1", "ep2"), ("p10", "ep1")] {
        let pinned = pin_endpoint(&storage, ep).await;
        RaftBackend::associate(&storage, PROJECT_ENDPOINT, project, ep, pinned)
            .await
            .unwrap();
    }
    // Twice is the same as once.
    let pinned = pin_endpoint(&storage, "ep1").await;
    RaftBackend::associate(&storage, PROJECT_ENDPOINT, "p1", "ep1", pinned)
        .await
        .unwrap();
    let pinned = pin::<EndpointGroupRecord>(&storage, ENDPOINT_GROUP, "grp1", || {
        CatalogProviderError::EndpointGroupNotFound("grp1".into())
    })
    .await
    .unwrap();
    RaftBackend::associate(&storage, PROJECT_ENDPOINT_GROUP, "p1", "grp1", pinned)
        .await
        .unwrap();

    assert!(
        RaftBackend::is_associated(&storage, PROJECT_ENDPOINT, "p1", "ep1")
            .await
            .unwrap()
    );
    assert!(
        !RaftBackend::is_associated(&storage, PROJECT_ENDPOINT, "p2", "ep1")
            .await
            .unwrap()
    );
    // `p1` does not pick up the associations of `p10`.
    let mut ids: Vec<_> =
        RaftBackend::associated::<EndpointRecord>(&storage, PROJECT_ENDPOINT, ENDPOINT, "p1")
            .await
            .unwrap()
            .into_iter()
            .map(|e| e.id)
            .collect();
    ids.sort();
    assert_eq!(ids, ["ep1", "ep2"]);
    let groups: Vec<_> = RaftBackend::associated::<EndpointGroupRecord>(
        &storage,
        PROJECT_ENDPOINT_GROUP,
        ENDPOINT_GROUP,
        "p1",
    )
    .await
    .unwrap();
    assert_eq!(groups.len(), 1);

    RaftBackend::dissociate(&storage, PROJECT_ENDPOINT, "p1", "ep2")
        .await
        .unwrap();
    assert!(
        !RaftBackend::is_associated(&storage, PROJECT_ENDPOINT, "p1", "ep2")
            .await
            .unwrap()
    );

    // The associations go with the endpoint and the group.
    RaftBackend::delete_endpoint_impl(&storage, "ep1")
        .await
        .unwrap();
    for project in ["p1", "p10"] {
        assert!(
            !RaftBackend::is_associated(&storage, PROJECT_ENDPOINT, project, "ep1")
                .await
                .unwrap()
        );
    }
    RaftBackend::delete_endpoint_group_impl(&storage, "grp1")
        .await
        .unwrap();
    assert!(
        !RaftBackend::is_associated(&storage, PROJECT_ENDPOINT_GROUP, "p1", "grp1")
            .await
            .unwrap()
    );
}

#[test]
fn association_key_roundtrip() {
    assert_eq!(assoc_id(&assoc_key("a:b", "c:d")), Some("c:d"));
    assert_eq!(assoc_id("garbage"), None);
}

#[tokio::test]
async fn list_filters_and_pages() {
    let storage = MockStorage::default();
    for id in ["reg1", "reg2"] {
        RaftBackend::create_region_impl(&storage, region(id, None))
            .await
            .unwrap();
    }
    RaftBackend::create_region_impl(&storage, region("reg3", Some("reg1")))
        .await
        .unwrap();
    for (id, enabled, name) in [("svc1", true, "nova"), ("svc2", true, "cinder")] {
        RaftBackend::create_service_impl(
            &storage,
            ServiceCreate {
                extra: HashMap::from([("name".into(), json!(name))]),
                ..service(id, enabled)
            },
        )
        .await
        .unwrap();
    }
    RaftBackend::create_service_impl(
        &storage,
        ServiceCreate {
            r#type: Some("volume".into()),
            ..service("svc3", true)
        },
    )
    .await
    .unwrap();
    for (id, svc, interface, reg) in [
        ("ep1", "svc1", "public", Some("reg1")),
        ("ep2", "svc1", "admin", Some("reg2")),
        ("ep3", "svc2", "public", None),
    ] {
        RaftBackend::create_endpoint_impl(
            &storage,
            EndpointCreate {
                interface: interface.into(),
                ..endpoint(id, svc, reg)
            },
        )
        .await
        .unwrap();
    }
    RaftBackend::create_endpoint_group_impl(&storage, group("grp1", "a"))
        .await
        .unwrap();
    RaftBackend::create_endpoint_group_impl(&storage, group("grp2", "b"))
        .await
        .unwrap();

    let paging = |marker: Option<&str>, reverse: bool| ListPagination {
        limit: Some(1),
        marker: marker.map(Into::into),
        page_reverse: reverse,
    };

    let storage = &storage;
    let regions = |p: RegionListParameters| async move {
        RaftBackend::list_regions_impl(storage, &p)
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.id)
            .collect::<Vec<_>>()
    };
    assert_eq!(regions(Default::default()).await, ["reg1", "reg2", "reg3"]);
    assert_eq!(
        regions(RegionListParameters {
            parent_region_id: Some("reg1".into()),
            ..Default::default()
        })
        .await,
        ["reg3"]
    );
    assert_eq!(
        regions(RegionListParameters {
            pagination: paging(Some("reg1"), false),
            ..Default::default()
        })
        .await,
        ["reg2", "reg3"]
    );
    assert_eq!(
        regions(RegionListParameters {
            pagination: paging(Some("reg3"), true),
            ..Default::default()
        })
        .await,
        ["reg1", "reg2"]
    );

    let services = |p: ServiceListParameters| async move {
        RaftBackend::list_services_impl(storage, &p)
            .await
            .unwrap()
            .into_iter()
            .map(|s| s.id)
            .collect::<Vec<_>>()
    };
    assert_eq!(services(Default::default()).await, ["svc1", "svc2", "svc3"]);
    assert_eq!(
        services(ServiceListParameters {
            name: Some("cinder".into()),
            ..Default::default()
        })
        .await,
        ["svc2"]
    );
    assert_eq!(
        services(ServiceListParameters {
            r#type: Some("volume".into()),
            ..Default::default()
        })
        .await,
        ["svc3"]
    );
    // The name is filtered before the page is cut.
    assert_eq!(
        services(ServiceListParameters {
            name: Some("cinder".into()),
            pagination: paging(None, false),
            ..Default::default()
        })
        .await,
        ["svc2"]
    );

    let endpoints = |p: EndpointListParameters| async move {
        RaftBackend::list_endpoints_impl(storage, &p)
            .await
            .unwrap()
            .into_iter()
            .map(|e| e.id)
            .collect::<Vec<_>>()
    };
    assert_eq!(endpoints(Default::default()).await, ["ep1", "ep2", "ep3"]);
    assert_eq!(
        endpoints(EndpointListParameters {
            interface: Some("public".into()),
            ..Default::default()
        })
        .await,
        ["ep1", "ep3"]
    );
    assert_eq!(
        endpoints(EndpointListParameters {
            service_id: Some("svc1".into()),
            region_id: Some("reg2".into()),
            ..Default::default()
        })
        .await,
        ["ep2"]
    );
    assert_eq!(
        endpoints(EndpointListParameters {
            pagination: paging(Some("ep1"), false),
            ..Default::default()
        })
        .await,
        ["ep2", "ep3"]
    );

    let groups = RaftBackend::list_endpoint_groups_impl(
        storage,
        &EndpointGroupListParameters {
            name: Some("b".into()),
        },
    )
    .await
    .unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].id, "grp2");
    assert_eq!(
        RaftBackend::list_endpoint_groups_impl(storage, &Default::default())
            .await
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn catalog_groups_enabled_endpoints_by_service() {
    let storage = MockStorage::default();
    let backend = RaftBackend::default();
    RaftBackend::create_service_impl(&storage, service("svc1", true))
        .await
        .unwrap();
    RaftBackend::create_service_impl(&storage, service("svc2", true))
        .await
        .unwrap();
    RaftBackend::create_service_impl(&storage, service("svc3", false))
        .await
        .unwrap();
    RaftBackend::create_endpoint_impl(&storage, endpoint("ep1", "svc1", None))
        .await
        .unwrap();
    RaftBackend::create_endpoint_impl(&storage, endpoint("ep2", "svc1", None))
        .await
        .unwrap();
    RaftBackend::create_endpoint_impl(
        &storage,
        EndpointCreate {
            enabled: false,
            ..endpoint("ep3", "svc1", None)
        },
    )
    .await
    .unwrap();
    RaftBackend::create_endpoint_impl(
        &storage,
        EndpointCreate {
            enabled: false,
            ..endpoint("ep4", "svc3", None)
        },
    )
    .await
    .unwrap();

    let catalog = backend.catalog(&storage, true).await.unwrap();
    let shape: Vec<_> = catalog
        .iter()
        .map(|(s, eps)| {
            (
                s.id.as_str(),
                eps.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(),
            )
        })
        .collect();
    // A service without endpoints is not part of the catalog, as with SQL.
    assert_eq!(shape, [("svc1", vec!["ep1", "ep2"])]);

    let disabled = backend.catalog(&storage, false).await.unwrap();
    let shape: Vec<_> = disabled
        .iter()
        .map(|(s, eps)| {
            (
                s.id.as_str(),
                eps.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(),
            )
        })
        .collect();
    assert_eq!(shape, [("svc3", vec!["ep4"])]);
}

#[tokio::test]
async fn catalog_is_cached_until_the_keyspaces_change() {
    let storage = MockStorage::default();
    let backend = RaftBackend::default();
    RaftBackend::create_service_impl(&storage, service("svc1", true))
        .await
        .unwrap();

    let first = backend.catalog(&storage, true).await.unwrap();
    assert!(Arc::ptr_eq(
        &first,
        &backend.catalog(&storage, true).await.unwrap()
    ));
    // The other flag is cached beside it, not instead of it.
    let other = backend.catalog(&storage, false).await.unwrap();
    assert!(other.is_empty());
    assert!(Arc::ptr_eq(
        &first,
        &backend.catalog(&storage, true).await.unwrap()
    ));

    RaftBackend::create_endpoint_impl(&storage, endpoint("ep1", "svc1", None))
        .await
        .unwrap();
    let second = backend.catalog(&storage, true).await.unwrap();
    assert!(!Arc::ptr_eq(&first, &second));
    assert_eq!(second[0].1.len(), 1);

    RaftBackend::update_service_impl(
        &storage,
        "svc1",
        ServiceUpdate {
            enabled: Some(false),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(backend.catalog(&storage, true).await.unwrap().is_empty());
}
