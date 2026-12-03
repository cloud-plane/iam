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
//! Project API types.

use std::collections::{BTreeSet, HashSet};

use openstack_keystone_core_types::resource as provider_types;

use crate::v3::project as api_types;

impl From<provider_types::ProjectOptions> for api_types::ProjectOptions {
    fn from(value: provider_types::ProjectOptions) -> Self {
        Self {
            immutable: value.immutable,
        }
    }
}

impl From<api_types::ProjectOptions> for provider_types::ProjectOptions {
    fn from(value: api_types::ProjectOptions) -> Self {
        Self {
            immutable: value.immutable,
        }
    }
}

impl From<provider_types::Project> for api_types::ProjectShort {
    fn from(value: provider_types::Project) -> Self {
        Self {
            domain_id: value.domain_id,
            enabled: value.enabled,
            id: value.id,
            name: value.name,
        }
    }
}

impl From<&provider_types::Project> for api_types::ProjectShort {
    fn from(value: &provider_types::Project) -> Self {
        Self {
            domain_id: value.domain_id.clone(),
            enabled: value.enabled,
            id: value.id.clone(),
            name: value.name.clone(),
        }
    }
}

impl From<provider_types::Project> for api_types::Project {
    fn from(value: provider_types::Project) -> Self {
        let opts: api_types::ProjectOptions = value.options.into();
        // A top-level project has the domain as its parent, as in
        // python-keystone where domains are the roots of the tree.
        let parent_id = value
            .parent_id
            .or_else(|| (!value.is_domain).then(|| value.domain_id.clone()));
        // A project acting as a domain is its own domain.
        let domain_id = if value.is_domain {
            value.id.clone()
        } else {
            value.domain_id
        };
        Self {
            description: value.description,
            domain_id,
            enabled: value.enabled,
            extra: value.extra,
            links: Some(crate::ResourceLinks::new(format!(
                "/v3/projects/{}",
                value.id
            ))),
            id: value.id,
            is_domain: value.is_domain,
            name: value.name,
            options: opts.immutable.is_some().then_some(opts),
            parent_id,
            tags: value.tags,
        }
    }
}

/// The project view of a domain: a project acting as a domain is its own
/// domain and has no parent.
impl From<provider_types::Domain> for api_types::Project {
    fn from(value: provider_types::Domain) -> Self {
        let opts: api_types::ProjectOptions = value.options.into();
        Self {
            description: value.description,
            domain_id: value.id.clone(),
            enabled: value.enabled,
            extra: value.extra,
            links: Some(crate::ResourceLinks::new(format!(
                "/v3/projects/{}",
                value.id
            ))),
            id: value.id,
            is_domain: true,
            name: value.name,
            options: opts.immutable.is_some().then_some(opts),
            parent_id: None,
            tags: Vec::new(),
        }
    }
}

impl From<api_types::ProjectCreate> for provider_types::ProjectCreate {
    fn from(value: api_types::ProjectCreate) -> Self {
        // The domain is the parent of a top-level project, as in python
        // keystone: grants inherited from the domain reach the project through
        // its chain of parents.
        let parent_id = value.parent_id.or_else(|| {
            (!value.is_domain)
                .then(|| value.domain_id.clone())
                .flatten()
        });
        Self {
            description: value.description,
            domain_id: value.domain_id,
            enabled: value.enabled,
            extra: value.extra,
            id: None,
            is_domain: value.is_domain,
            name: value.name,
            options: value.options.map(Into::into),
            parent_id,
            tags: value.tags,
        }
    }
}

impl From<api_types::ProjectUpdateRequest> for provider_types::ProjectUpdate {
    fn from(value: api_types::ProjectUpdateRequest) -> Self {
        let project = value.project;
        Self {
            description: project.description.map(Some),
            enabled: project.enabled,
            extra: project.extra,
            name: project.name,
            options: project.options.map(Into::into),
            tags: project.tags,
        }
    }
}

impl From<api_types::ProjectListParameters> for provider_types::ProjectListParameters {
    fn from(value: api_types::ProjectListParameters) -> Self {
        Self {
            domain_id: value.domain_id,
            ids: value.ids.map(|s| HashSet::from([s])),
            name: value.name,
            parent_id: value.parent_id,
            is_domain: value.is_domain,
            enabled: value.enabled,
            tags: parse_tag_filter(value.tags),
            tags_any: parse_tag_filter(value.tags_any),
            not_tags: parse_tag_filter(value.not_tags),
            not_tags_any: parse_tag_filter(value.not_tags_any),
            pagination: Default::default(),
        }
    }
}

/// Split a comma-separated tag filter into a set of tags.
fn parse_tag_filter(value: Option<String>) -> Option<BTreeSet<String>> {
    value.map(|v| v.split(',').map(String::from).collect())
}

#[cfg(test)]
mod parent_tests {
    use super::*;

    fn provider_project(parent_id: Option<&str>, is_domain: bool) -> provider_types::Project {
        provider_types::Project {
            id: "pid".into(),
            name: "name".into(),
            domain_id: "did".into(),
            is_domain,
            parent_id: parent_id.map(String::from),
            ..Default::default()
        }
    }

    #[test]
    fn top_level_project_reports_the_domain_as_parent() {
        let project = api_types::Project::from(provider_project(None, false));
        assert_eq!(project.parent_id.as_deref(), Some("did"));
    }

    #[test]
    fn nested_project_keeps_its_parent() {
        let project = api_types::Project::from(provider_project(Some("ppid"), false));
        assert_eq!(project.parent_id.as_deref(), Some("ppid"));
    }

    #[test]
    fn domain_project_is_its_own_domain() {
        let project = api_types::Project::from(provider_project(None, true));
        assert_eq!(project.domain_id, "pid");
    }

    #[test]
    fn domain_view_is_its_own_domain_without_parent() {
        let project = api_types::Project::from(provider_types::Domain {
            id: "did".into(),
            name: "name".into(),
            enabled: true,
            ..Default::default()
        });
        assert!(project.is_domain);
        assert_eq!(project.domain_id, "did");
        assert_eq!(project.parent_id, None);
    }

    #[test]
    fn domain_project_has_no_parent() {
        let project = api_types::Project::from(provider_project(None, true));
        assert_eq!(project.parent_id, None);
    }

    #[test]
    fn create_with_the_domain_as_parent_keeps_it() {
        let request = api_types::ProjectCreateBuilder::default()
            .name("name")
            .domain_id("did")
            .parent_id("did")
            .build()
            .expect("valid request");
        let create = provider_types::ProjectCreate::from(request);
        assert_eq!(create.parent_id.as_deref(), Some("did"));
    }

    #[test]
    fn create_without_parent_uses_the_domain() {
        let request = api_types::ProjectCreateBuilder::default()
            .name("name")
            .domain_id("did")
            .build()
            .expect("valid request");
        let create = provider_types::ProjectCreate::from(request);
        assert_eq!(create.parent_id.as_deref(), Some("did"));
    }

    #[test]
    fn create_domain_has_no_parent() {
        let request = api_types::ProjectCreateBuilder::default()
            .name("name")
            .is_domain(true)
            .build()
            .expect("valid request");
        let create = provider_types::ProjectCreate::from(request);
        assert_eq!(create.parent_id, None);
    }
}
