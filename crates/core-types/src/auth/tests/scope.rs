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

use super::*;

#[test]
fn test_authz_validate_project() {
    assert!(
        ScopeInfo::Project {
            project: make_project().into(),
            project_domain: make_domain(),
        }
        .validate()
        .is_ok()
    );
}

#[test]
fn test_authz_validate_project_disabled() {
    if let Err(AuthenticationError::ProjectDisabled(..)) = (ScopeInfo::Project {
        project: make_disabled_project().into(),
        project_domain: make_domain(),
    })
    .validate()
    {
    } else {
        panic!("should fail when project is not enabled");
    }
}

#[test]
fn test_authz_validate_domain() {
    assert!(ScopeInfo::Domain(make_domain()).validate().is_ok());
}

#[test]
fn test_authz_validate_domain_disabled() {
    if let Err(AuthenticationError::DomainDisabled(..)) =
        ScopeInfo::Domain(make_disabled_domain()).validate()
    {
    } else {
        panic!("should fail when domain is not enabled");
    }
}

#[test]
fn test_authz_validate_system() {
    let authz = ScopeInfo::System("system".into());
    assert!(authz.validate().is_ok());
}

#[test]
fn test_authz_validate_unscoped() {
    let authz = ScopeInfo::Unscoped;
    assert!(authz.validate().is_ok());
}

#[test]
fn test_authz_validation_disabled_project() {
    let scope = ScopeInfo::Project {
        project: make_disabled_project().into(),
        project_domain: make_domain(),
    };
    assert!(matches!(
        scope.validate(),
        Err(AuthenticationError::ProjectDisabled(id)) if id == "pid"
    ));
}

#[test]
fn test_authz_validation_disabled_domain() {
    let scope = ScopeInfo::Domain(make_disabled_domain());
    assert!(matches!(
        scope.validate(),
        Err(AuthenticationError::DomainDisabled(id)) if id == "did"
    ));
}

// --- AuthzInfo::try_set_roles failure path ---

#[test]
fn test_try_set_roles_success() {
    let mut authz = AuthzInfo {
        scope: ScopeInfo::Project {
            project: make_project().into(),
            project_domain: make_domain(),
        },
        roles: None,
    };
    let assignment = AssignmentBuilder::default()
        .actor_id("uid")
        .role_id("admin")
        .role_name("admin")
        .target_id("pid")
        .r#type(AssignmentType::UserProject)
        .inherited(false)
        .build()
        .unwrap();
    assert!(authz.try_set_roles(vec![assignment]).is_ok());
    assert_eq!(authz.roles.as_ref().unwrap().len(), 1);
    assert_eq!(authz.roles.as_ref().unwrap()[0].id, "admin");
}

// --- AuthzInfo::roles() ---

#[test]
fn test_authz_roles_empty() {
    let mut authz = AuthzInfo {
        scope: ScopeInfo::Unscoped,
        roles: None,
    };
    authz.roles(std::iter::empty::<RoleRef>());
    assert!(authz.roles.is_some());
    assert!(authz.roles.as_ref().unwrap().is_empty());
}

#[test]
fn test_authz_roles_multiple() {
    let mut authz = AuthzInfo {
        scope: ScopeInfo::Unscoped,
        roles: None,
    };
    let r1 = RoleRefBuilder::default()
        .id("r1")
        .name("reader")
        .build()
        .unwrap();
    let r2 = RoleRefBuilder::default()
        .id("r2")
        .name("writer")
        .build()
        .unwrap();
    authz.roles(vec![r1, r2].into_iter());
    assert_eq!(authz.roles.as_ref().unwrap().len(), 2);
}

// --- ScopeInfo::validate() for TrustProject ---

#[test]
fn test_authz_validate_trust_project() {
    let scope = ScopeInfo::TrustProject(Box::new(TrustProjectInfo {
        trust: make_trust_no_project(),
        project: make_project().into(),
        project_domain: make_domain(),
    }));
    assert!(scope.validate().is_ok());
}

#[test]
fn test_authz_validate_trust_project_disabled_project() {
    let scope = ScopeInfo::TrustProject(Box::new(TrustProjectInfo {
        trust: make_trust_no_project(),
        project: make_disabled_project().into(),
        project_domain: make_domain(),
    }));
    assert!(matches!(
        scope.validate(),
        Err(AuthenticationError::ProjectDisabled(_))
    ));
}

#[test]
fn test_authz_validate_trust_project_disabled_domain() {
    let scope = ScopeInfo::TrustProject(Box::new(TrustProjectInfo {
        trust: make_trust_no_project(),
        project: make_project().into(),
        project_domain: make_disabled_domain(),
    }));
    assert!(matches!(
        scope.validate(),
        Err(AuthenticationError::DomainDisabled(_))
    ));
}

#[test]
fn test_scope_info_domain_eq_same_id_and_enabled() {
    assert_eq!(
        ScopeInfo::Domain(make_domain()),
        ScopeInfo::Domain(make_domain())
    );
}

#[test]
fn test_scope_info_domain_eq_different_id_is_false() {
    let other = DomainRef {
        id: "other_did".into(),
        ..make_domain()
    };
    assert_ne!(ScopeInfo::Domain(make_domain()), ScopeInfo::Domain(other));
}

#[test]
fn test_scope_info_domain_eq_different_enabled_is_false() {
    assert_ne!(
        ScopeInfo::Domain(make_domain()),
        ScopeInfo::Domain(make_disabled_domain())
    );
}

#[test]
fn test_scope_info_project_eq_same_fields() {
    let a = ScopeInfo::Project {
        project: make_project().into(),
        project_domain: make_domain(),
    };
    let b = ScopeInfo::Project {
        project: make_project().into(),
        project_domain: make_domain(),
    };
    assert_eq!(a, b);
}

#[test]
fn test_scope_info_project_eq_different_project_id_is_false() {
    let a = ScopeInfo::Project {
        project: make_project().into(),
        project_domain: make_domain(),
    };
    let b = ScopeInfo::Project {
        project: make_project2().into(),
        project_domain: make_domain(),
    };
    assert_ne!(a, b);
}

#[test]
fn test_scope_info_project_eq_different_domain_id_is_false() {
    let a = ScopeInfo::Project {
        project: make_project().into(),
        project_domain: make_domain(),
    };
    let b = ScopeInfo::Project {
        project: ProjectRef {
            domain_id: "other_did".into(),
            ..make_project().into()
        },
        project_domain: make_domain(),
    };
    assert_ne!(a, b);
}

#[test]
fn test_scope_info_project_eq_different_project_enabled_is_false() {
    let a = ScopeInfo::Project {
        project: make_project().into(),
        project_domain: make_domain(),
    };
    let b = ScopeInfo::Project {
        project: make_disabled_project().into(),
        project_domain: make_domain(),
    };
    assert_ne!(a, b);
}

#[test]
fn test_scope_info_project_eq_different_project_domain_enabled_is_false() {
    let a = ScopeInfo::Project {
        project: make_project().into(),
        project_domain: make_domain(),
    };
    let b = ScopeInfo::Project {
        project: make_project().into(),
        project_domain: make_disabled_domain(),
    };
    assert_ne!(a, b);
}

#[test]
fn test_scope_info_system_eq() {
    assert_eq!(
        ScopeInfo::System("system".into()),
        ScopeInfo::System("system".into())
    );
    assert_ne!(
        ScopeInfo::System("system".into()),
        ScopeInfo::System("other".into())
    );
}

#[test]
fn test_scope_info_trust_project_eq_delegates_to_trust_project_info() {
    let a = ScopeInfo::TrustProject(Box::new(make_trust_project_info("t1", "p1")));
    let b = ScopeInfo::TrustProject(Box::new(make_trust_project_info("t1", "p1")));
    assert_eq!(a, b);

    let c = ScopeInfo::TrustProject(Box::new(make_trust_project_info("t2", "p1")));
    assert_ne!(a, c);
}

#[test]
fn test_scope_info_unscoped_eq() {
    assert_eq!(ScopeInfo::Unscoped, ScopeInfo::Unscoped);
}

#[test]
fn test_scope_info_cross_variant_never_equal() {
    assert_ne!(ScopeInfo::Domain(make_domain()), ScopeInfo::Unscoped);
    assert_ne!(
        ScopeInfo::System("system".into()),
        ScopeInfo::Domain(make_domain())
    );
    assert_ne!(
        ScopeInfo::Project {
            project: make_project().into(),
            project_domain: make_domain(),
        },
        ScopeInfo::Unscoped
    );
}

#[test]
fn test_trust_project_info_eq_same_ids() {
    assert_eq!(
        make_trust_project_info("t1", "p1"),
        make_trust_project_info("t1", "p1")
    );
}

#[test]
fn test_trust_project_info_eq_different_trust_id_is_false() {
    assert_ne!(
        make_trust_project_info("t1", "p1"),
        make_trust_project_info("t2", "p1")
    );
}

#[test]
fn test_trust_project_info_eq_different_project_id_is_false() {
    assert_ne!(
        make_trust_project_info("t1", "p1"),
        make_trust_project_info("t1", "p2")
    );
}
