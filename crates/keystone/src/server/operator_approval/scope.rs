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
//! Routes covered by each session approval scope.
//!
//! The lists name exactly what the matching `keystone-manage` commands call.
//! Anything not listed, `DELETE` in particular, needs a single-request
//! approval.
use axum::http::Method;

use openstack_keystone_api_types::v4::operator_approval::ApprovalScope;

/// `(methods, path pattern)`; `*` matches one path segment.
type Route = (&'static str, &'static str);

const BOOTSTRAP: &[Route] = &[
    ("POST", "/v3/auth/tokens"),
    ("GET POST", "/v3/domains"),
    ("GET POST", "/v3/projects"),
    ("GET", "/v3/projects/*"),
    ("PUT", "/v3/projects/*/users/*/roles/*"),
    ("GET POST", "/v3/users"),
    ("PUT", "/v3/users/*"),
    ("GET POST", "/v3/roles"),
    ("HEAD PUT", "/v3/roles/*/implies/*"),
    ("PUT", "/v3/system/users/*/roles/*"),
    ("GET POST", "/v3/services"),
    ("GET PATCH", "/v3/services/*"),
    ("GET POST", "/v3/endpoints"),
    ("GET PATCH", "/v3/endpoints/*"),
];

const CATALOG: &[Route] = &[
    ("GET POST", "/v3/services"),
    ("GET PATCH", "/v3/services/*"),
    ("GET POST", "/v3/endpoints"),
    ("GET PATCH", "/v3/endpoints/*"),
];

const MAPPING: &[Route] = &[
    ("GET POST", "/v4/mappings/rulesets"),
    ("GET", "/v4/mappings/rulesets/*"),
];

const OAUTH2: &[Route] = &[
    ("GET POST", "/v4/oauth2/*/clients"),
    ("GET PUT", "/v4/oauth2/*/clients/*"),
    ("GET", "/v4/oauth2/*/sessions"),
    ("POST", "/v4/oauth2/*/ensure-signing-key"),
    ("GET", "/v4/oauth2/*/local-emergency-candidates"),
];

fn matches(pattern: &str, path: &str) -> bool {
    let mut actual = path.split('/');
    pattern.split('/').all(|expected| {
        actual.next().is_some_and(|segment| match expected {
            "*" => !matches!(segment, "" | "." | ".."),
            _ => expected == segment,
        })
    }) && actual.next().is_none()
}

/// Whether `scope` covers the request. `path_and_query` is the request target.
/// Whether a session approval of `scope` allows the request.
pub fn covers(scope: ApprovalScope, method: &Method, path_and_query: &str) -> bool {
    let path = path_and_query
        .split_once('?')
        .map_or(path_and_query, |(path, _)| path);
    let routes = match scope {
        ApprovalScope::Bootstrap => BOOTSTRAP,
        ApprovalScope::Catalog => CATALOG,
        ApprovalScope::Mapping => MAPPING,
        ApprovalScope::Oauth2 => OAUTH2,
    };
    routes.iter().any(|(methods, pattern)| {
        methods.split(' ').any(|m| m == method.as_str()) && matches(pattern, path)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [ApprovalScope; 4] = [
        ApprovalScope::Bootstrap,
        ApprovalScope::Catalog,
        ApprovalScope::Mapping,
        ApprovalScope::Oauth2,
    ];

    #[test]
    fn scope_covers_only_its_routes() {
        let scope = ApprovalScope::Catalog;
        assert!(covers(scope, &Method::GET, "/v3/services?type=identity"));
        assert!(covers(scope, &Method::PATCH, "/v3/endpoints/e1"));
        assert!(!covers(scope, &Method::PATCH, "/v3/endpoints/e1/extra"));
        assert!(!covers(scope, &Method::PATCH, "/v3/endpoints/.."));
        assert!(!covers(scope, &Method::GET, "/v3/credentials"));
    }

    #[test]
    fn no_scope_covers_delete_or_privileged_actions() {
        for scope in ALL {
            for path in ["/v3/services/s", "/v4/oauth2/d/clients/c", "/v3/users/u"] {
                assert!(!covers(scope, &Method::DELETE, path), "{scope} {path}");
            }
            for path in [
                "/v4/oauth2/d/rotate-signing-key",
                "/v4/oauth2/d/confirm-rotate-signing-key",
                "/v4/oauth2/d/reconcile-local-emergency-key",
                "/v4/oauth2/d/clients/c/rotate-secret",
                "/v4/oauth2/d/revocations",
                "/v4/mappings/rulesets/r/rules/mutate",
            ] {
                assert!(!covers(scope, &Method::POST, path), "{scope} {path}");
            }
            assert!(!covers(scope, &Method::PUT, "/v4/mappings/rulesets/r"));
        }
    }
}
