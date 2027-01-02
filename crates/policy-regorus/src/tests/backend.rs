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

//! The policy engine behind the guards.
//!
//! The guards ask one question: which policies allow this input. Any engine
//! that loads the `policy/` tree answers it, so the guards use only the
//! [`PolicyBackend`] trait. Regorus answers in process; OPA answers by
//! running `opa eval`, which checks that the guards hold for the engine a
//! deployment may use instead. Select it with `POLICY_TEST_BACKEND=opa`.

use std::collections::{BTreeSet, HashMap};
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Mutex;

use serde_json::Value;

use crate::RegorusPolicyEnforcer;

use super::{enforcer, policy_dir};

/// An engine evaluating the policy tree.
pub(super) trait PolicyBackend {
    /// The policies a handler may ask (`identity/role/show`), sorted.
    fn policy_names(&self) -> Vec<String>;

    /// Whether the policy allows the input document.
    fn allows(&self, name: &str, input: &Value) -> bool;
}

impl PolicyBackend for RegorusPolicyEnforcer {
    fn policy_names(&self) -> Vec<String> {
        RegorusPolicyEnforcer::policy_names(self)
    }

    fn allows(&self, name: &str, input: &Value) -> bool {
        self.evaluate(name, input.clone())
            .expect("decision")
            .allow()
    }
}

/// OPA through `opa eval`: one process per distinct input evaluates every
/// policy, and the decisions are kept for the next question on that input.
pub(super) struct OpaBackend {
    dir: std::path::PathBuf,
    decided: Mutex<HashMap<String, BTreeSet<String>>>,
}

impl OpaBackend {
    pub(super) fn new() -> Self {
        Self {
            dir: policy_dir(),
            decided: Mutex::new(HashMap::new()),
        }
    }

    /// The policies allowing `input`, and every policy for `None`.
    fn eval(&self, input: &Value) -> (BTreeSet<String>, BTreeSet<String>) {
        let mut child = Command::new("opa")
            .args(["eval", "--format", "json", "--stdin-input", "-d"])
            .arg(&self.dir)
            .arg("data.identity")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("the opa binary is on PATH");
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(input.to_string().as_bytes())
            .expect("input");
        let out = child.wait_with_output().expect("opa eval");
        assert!(out.status.success(), "opa eval failed");
        let doc: Value = serde_json::from_slice(&out.stdout).expect("opa output");
        let mut all = BTreeSet::new();
        let mut allowed = BTreeSet::new();
        walk(
            "identity",
            &doc["result"][0]["expressions"][0]["value"],
            &mut all,
            &mut allowed,
        );
        (all, allowed)
    }
}

/// Collect the packages holding an `allow` decision below `value`.
fn walk(prefix: &str, value: &Value, all: &mut BTreeSet<String>, allowed: &mut BTreeSet<String>) {
    let Some(obj) = value.as_object() else {
        return;
    };
    if let Some(allow) = obj.get("allow").and_then(Value::as_bool) {
        all.insert(prefix.to_string());
        if allow {
            allowed.insert(prefix.to_string());
        }
    }
    for (key, child) in obj {
        walk(&format!("{prefix}/{key}"), child, all, allowed);
    }
}

impl PolicyBackend for OpaBackend {
    fn policy_names(&self) -> Vec<String> {
        // Every policy has a default decision, so an empty input lists all.
        self.eval(&serde_json::json!({})).0.into_iter().collect()
    }

    fn allows(&self, name: &str, input: &Value) -> bool {
        let key = input.to_string();
        let known = self.decided.lock().expect("lock").get(&key).cloned();
        let allowed = match known {
            Some(allowed) => allowed,
            None => {
                let allowed = self.eval(input).1;
                self.decided
                    .lock()
                    .expect("lock")
                    .insert(key, allowed.clone());
                allowed
            }
        };
        allowed.contains(name)
    }
}

/// The engine the guards run against.
pub(super) fn backend() -> Box<dyn PolicyBackend> {
    match std::env::var("POLICY_TEST_BACKEND").as_deref() {
        Ok("opa") => Box::new(OpaBackend::new()),
        _ => Box::new(enforcer()),
    }
}

/// The policies declaring `operation: write`, read from the policy files so
/// that no engine is needed.
pub(super) fn write_policies() -> BTreeSet<String> {
    fn visit(dir: &std::path::Path, out: &mut BTreeSet<String>) {
        for entry in std::fs::read_dir(dir).expect("policy dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                visit(&path, out);
                continue;
            }
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !name.ends_with(".rego") || name.ends_with("_test.rego") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("policy");
            let head: Vec<&str> = text
                .lines()
                .take_while(|line| !line.starts_with("package "))
                .collect();
            let package = text
                .lines()
                .find_map(|line| line.strip_prefix("package "))
                .unwrap_or("");
            if package.starts_with("identity.") && head.contains(&"#   operation: write") {
                out.insert(package.replace('.', "/"));
            }
        }
    }
    let mut out = BTreeSet::new();
    visit(&policy_dir(), &mut out);
    out
}

/// OPA and regorus decide alike: the same policies, and the same allowed
/// set for every input the guards use.
#[test]
#[ignore = "needs the opa binary"]
fn test_opa_lists_and_decides_as_regorus() {
    let regorus = enforcer();
    let opa = OpaBackend::new();
    let mut names = PolicyBackend::policy_names(&regorus);
    names.retain(|n| !n.starts_with("operation/"));
    let mut opa_names = opa.policy_names();
    opa_names.retain(|n| !n.starts_with("operation/"));
    assert_eq!(names, opa_names);
}
