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

use openstack_keystone_core_types::resource::{DomainRef, ProjectRef};
use serde_json::json;

use super::*;
use crate::assignment::MockAssignmentProvider;
use crate::auth::tests::{
    assignment_with_role, make_project_scope, make_trust_scope, make_user_identity,
};
use crate::provider::Provider;
use crate::resource::MockResourceProvider;
use crate::tests::get_mocked_state;

fn api_token_subject() -> ValidatedSecurityContext {
    let authz = AuthzInfoBuilder::default()
        .scope(ScopeInfo::Unscoped)
        .roles(Vec::new())
        .build()
        .unwrap();
    ValidatedSecurityContext::test_new(
        SecurityContextTestingBuilder::default()
            .authentication_context(AuthenticationContext::OAuth2AccessToken { scopes: Vec::new() })
            .principal(make_user_identity("uid"))
            .authorization(authz)
            .build(),
    )
}

fn resources(project_enabled: bool) -> MockResourceProvider {
    let mut mock = MockResourceProvider::default();
    mock.expect_get_project_ref()
        .returning(move |_, id| match id {
            "pid" => Ok(Some(ProjectRef {
                id: "pid".into(),
                domain_id: "d1".into(),
                enabled: project_enabled,
                name: "p".into(),
                ..Default::default()
            })),
            _ => Ok(None),
        });
    mock.expect_get_domain_ref().returning(|_, id| match id {
        "d1" | "d2" => Ok(Some(DomainRef {
            id: id.into(),
            name: id.into(),
            enabled: true,
        })),
        _ => Ok(None),
    });
    mock
}

fn assignments(roles: bool) -> MockAssignmentProvider {
    let mut mock = MockAssignmentProvider::default();
    mock.expect_list_role_assignments().returning(move |_, _| {
        Ok(if roles {
            vec![assignment_with_role("rid")]
        } else {
            vec![]
        })
    });
    mock
}

#[tokio::test]
async fn test_bind_project_resolves_roles_live() {
    let state = get_mocked_state(
        None,
        Some(
            Provider::mocked_builder()
                .mock_resource(resources(true))
                .mock_assignment(assignments(true)),
        ),
    )
    .await;
    let subject = api_token_subject();

    let bound = bind_target(&state, &subject, &RequestTarget::Project("pid".into()))
        .await
        .unwrap();

    let authz = bound.authorization().unwrap();
    assert!(matches!(&authz.scope, ScopeInfo::Project { project, .. } if project.id == "pid"));
    assert_eq!(authz.effective_roles().map(<[_]>::len), Some(1));
    // The subject itself is untouched.
    assert!(matches!(
        subject.authorization().unwrap().scope,
        ScopeInfo::Unscoped
    ));
    assert!(matches!(
        bound.authentication_context(),
        AuthenticationContext::OAuth2AccessToken { .. }
    ));
}

#[tokio::test]
async fn test_bind_domain() {
    let state = get_mocked_state(
        None,
        Some(
            Provider::mocked_builder()
                .mock_resource(resources(true))
                .mock_assignment(assignments(true)),
        ),
    )
    .await;

    let bound = bind_target(
        &state,
        &api_token_subject(),
        &RequestTarget::Domain("d2".into()),
    )
    .await
    .unwrap();

    assert!(matches!(&bound.authorization().unwrap().scope, ScopeInfo::Domain(d) if d.id == "d2"));
}

#[tokio::test]
async fn test_bind_without_roles_is_forbidden() {
    let state = get_mocked_state(
        None,
        Some(
            Provider::mocked_builder()
                .mock_resource(resources(true))
                .mock_assignment(assignments(false)),
        ),
    )
    .await;

    let err = bind_target(
        &state,
        &api_token_subject(),
        &RequestTarget::Project("pid".into()),
    )
    .await
    .unwrap_err();

    assert!(matches!(err, TargetError::Forbidden), "{err:?}");
}

#[tokio::test]
async fn test_bind_unknown_or_disabled_target_not_found() {
    let state = get_mocked_state(
        None,
        Some(Provider::mocked_builder().mock_resource(resources(false))),
    )
    .await;
    for target in [
        RequestTarget::Project("missing".into()),
        // Disabled.
        RequestTarget::Project("pid".into()),
        RequestTarget::Domain("missing".into()),
    ] {
        let err = bind_target(&state, &api_token_subject(), &target)
            .await
            .unwrap_err();
        assert!(matches!(err, TargetError::NotFound), "{target:?}: {err:?}");
    }
}

#[tokio::test]
async fn test_bind_other_credentials_keep_their_scope() {
    let state = get_mocked_state(
        None,
        Some(Provider::mocked_builder().mock_resource(resources(true))),
    )
    .await;
    let scoped = |scope: ScopeInfo, context: AuthenticationContext| {
        ValidatedSecurityContext::test_new(
            SecurityContextTestingBuilder::default()
                .authentication_context(context)
                .principal(make_user_identity("uid"))
                .authorization(
                    AuthzInfoBuilder::default()
                        .scope(scope)
                        .roles(Vec::new())
                        .build()
                        .unwrap(),
                )
                .build(),
        )
    };

    // The same target is fine, and changes nothing.
    let same = scoped(make_project_scope("pid"), AuthenticationContext::Password);
    let bound = bind_target(&state, &same, &RequestTarget::Project("pid".into()))
        .await
        .unwrap();
    assert_eq!(bound.authorization(), same.authorization());

    // Another target is a conflict, scoped or not.
    for subject in [
        same,
        scoped(ScopeInfo::Unscoped, AuthenticationContext::Password),
    ] {
        let err = bind_target(&state, &subject, &RequestTarget::Domain("d2".into()))
            .await
            .unwrap_err();
        assert!(matches!(err, TargetError::Conflict), "{err:?}");
    }
}

#[tokio::test]
async fn test_bind_token_scoped_elsewhere_conflicts() {
    let state = get_mocked_state(
        None,
        Some(Provider::mocked_builder().mock_resource(resources(true))),
    )
    .await;
    let subject = ValidatedSecurityContext::test_new(
        SecurityContextTestingBuilder::default()
            .authentication_context(AuthenticationContext::OAuth2AccessToken { scopes: Vec::new() })
            .principal(make_user_identity("uid"))
            .authorization(
                AuthzInfoBuilder::default()
                    .scope(make_project_scope("other"))
                    .roles(Vec::new())
                    .build()
                    .unwrap(),
            )
            .build(),
    );

    let err = bind_target(&state, &subject, &RequestTarget::Project("pid".into()))
        .await
        .unwrap_err();

    assert!(matches!(err, TargetError::Conflict), "{err:?}");
}

/// A context of a credential that carries its own `scope`.
fn scoped_subject(scope: ScopeInfo, context: AuthenticationContext) -> ValidatedSecurityContext {
    ValidatedSecurityContext::test_new(
        SecurityContextTestingBuilder::default()
            .authentication_context(context)
            .principal(make_user_identity("uid"))
            .authorization(
                AuthzInfoBuilder::default()
                    .scope(scope)
                    .roles(Vec::new())
                    .build()
                    .unwrap(),
            )
            .build(),
    )
}

#[tokio::test]
async fn test_bind_system_resolves_system_assignments() {
    // System assignments are stored on the target `system`.
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .withf(|_, q| q.system_id.as_deref() == Some("system"))
        .returning(|_, _| Ok(vec![assignment_with_role("rid")]));
    let state = get_mocked_state(
        None,
        Some(Provider::mocked_builder().mock_assignment(assignment_mock)),
    )
    .await;

    let bound = bind_target(&state, &api_token_subject(), &RequestTarget::System)
        .await
        .unwrap();

    let authz = bound.authorization().unwrap();
    assert!(matches!(&authz.scope, ScopeInfo::System(s) if s == "system"));
    assert_eq!(authz.effective_roles().map(<[_]>::len), Some(1));
}

#[tokio::test]
async fn test_bind_system_scoped_credential_to_system() {
    let state = get_mocked_state(None, None).await;
    // Both spellings are in use for the one system scope.
    for spelling in ["system", "all"] {
        let subject = scoped_subject(
            ScopeInfo::System(spelling.into()),
            AuthenticationContext::Password,
        );

        let bound = bind_target(&state, &subject, &RequestTarget::System)
            .await
            .unwrap();

        assert_eq!(bound.authorization(), subject.authorization());
    }
}

#[tokio::test]
async fn test_bind_trust_scoped_credential_to_its_project() {
    let state = get_mocked_state(None, None).await;
    let subject = scoped_subject(
        make_trust_scope("trustor", "uid", "pid", None),
        AuthenticationContext::Password,
    );

    let bound = bind_target(&state, &subject, &RequestTarget::Project("pid".into()))
        .await
        .unwrap();

    assert_eq!(bound.authorization(), subject.authorization());
}

#[tokio::test]
async fn test_bind_conflict_does_not_look_up_the_target() {
    // No resource expectations: a lookup would panic. The answer must not
    // depend on whether the named target exists.
    let state = get_mocked_state(None, None).await;
    let subject = scoped_subject(make_project_scope("own"), AuthenticationContext::Password);
    for target in [
        RequestTarget::Project("pid".into()),
        RequestTarget::Project("missing".into()),
        RequestTarget::Domain("d2".into()),
        RequestTarget::System,
    ] {
        let err = bind_target(&state, &subject, &target).await.unwrap_err();
        assert!(matches!(err, TargetError::Conflict), "{target:?}: {err:?}");
    }
}

#[tokio::test]
async fn test_check_operation_follows_policy() {
    for (policy_allow, allowed) in [(true, true), (false, false)] {
        let state = crate::api::tests::get_mocked_state(
            Provider::mocked_builder()
                .mock_resource(resources(true))
                .mock_assignment(assignments(true)),
            policy_allow,
            None,
        )
        .await;

        let res = check_operation(
            &state,
            &api_token_subject(),
            &RequestTarget::Project("pid".into()),
            "identity/resource/project/show",
            json!({}),
            None,
        )
        .await;

        if allowed {
            assert!(res.is_ok(), "{res:?}");
        } else {
            assert!(matches!(res, Err(TargetError::Denied)), "{res:?}");
        }
    }
}
