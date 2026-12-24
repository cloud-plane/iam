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
//! # Operator approval configuration (ADR 0050)
use std::path::PathBuf;

use serde::{Deserialize, Deserializer, de::Error};

/// `[operator_approval]`: require a FIDO2 signature of a named operator for
/// requests on the admin interface.
#[derive(Clone, Debug, Deserialize)]
pub struct OperatorApprovalSection {
    /// Require approvals. Read at start-up.
    #[serde(default)]
    pub enabled: bool,

    /// Name of this deployment, shown in every challenge. Letters, digits,
    /// `.`, `_` and `-`.
    #[serde(default = "default_cluster_name", deserialize_with = "cluster_name")]
    pub cluster_name: String,

    /// File listing operator keys, one `<name> <sk key type> <base64>` per
    /// line. The service user must not be able to write it.
    #[serde(default = "default_keys_file")]
    pub operator_keys_file: PathBuf,

    /// Refuse a keys file the service user could replace. Disable only for
    /// development, where one user runs everything.
    #[serde(default = "default_require_protected")]
    pub require_protected_keys_file: bool,

    /// Seconds an unsigned challenge stays valid.
    #[serde(default = "default_challenge_ttl")]
    pub challenge_ttl: u32,

    /// Seconds an approval stays valid.
    #[serde(default = "default_approval_ttl")]
    pub approval_ttl: u32,
}

impl Default for OperatorApprovalSection {
    fn default() -> Self {
        Self {
            enabled: false,
            cluster_name: default_cluster_name(),
            operator_keys_file: default_keys_file(),
            require_protected_keys_file: default_require_protected(),
            challenge_ttl: default_challenge_ttl(),
            approval_ttl: default_approval_ttl(),
        }
    }
}

fn default_cluster_name() -> String {
    "keystone".to_string()
}

/// The name is part of the signed line, so it must not look like another field.
fn cluster_name<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let name = String::deserialize(deserializer)?;
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(D::Error::custom(
            "cluster_name may only contain letters, digits, `.`, `_` and `-`",
        ));
    }
    Ok(name)
}

fn default_require_protected() -> bool {
    true
}

fn default_keys_file() -> PathBuf {
    PathBuf::from("/etc/keystone/operator_keys")
}

fn default_challenge_ttl() -> u32 {
    180
}

fn default_approval_ttl() -> u32 {
    300
}

#[cfg(test)]
mod tests {
    use config::{Config, File, FileFormat};

    use super::*;

    fn parse(ini: &str) -> Result<OperatorApprovalSection, config::ConfigError> {
        Config::builder()
            .add_source(File::from_str(ini, FileFormat::Ini))
            .build()?
            .get::<OperatorApprovalSection>("s")
    }

    #[test]
    fn cluster_name_is_restricted() {
        let section = parse("[s]\ncluster_name = prod-1.eu_a").expect("valid");
        assert_eq!(section.cluster_name, "prod-1.eu_a");
        assert!(section.require_protected_keys_file);
        for name in ["prod session scope=catalog", "a=b", "\"\""] {
            assert!(
                parse(&format!("[s]\ncluster_name = {name}")).is_err(),
                "{name}"
            );
        }
    }
}
