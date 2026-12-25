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
//! Verification of SSH signatures made with FIDO2 security keys.
// Crypto inventory: OPS-1
use std::path::Path;

use ssh_key::{HashAlg, PublicKey, SshSig, public::KeyData};
use thiserror::Error;

use openstack_keystone_api_types::v4::operator_approval::SIGNATURE_NAMESPACE;

use super::ApprovedOperator;

/// `SSH_SK_USER_PRESENCE_REQD`: the key was touched.
const FLAG_USER_PRESENT: u8 = 0x01;
/// `SSH_SK_USER_VERIFICATION_REQD`: PIN or biometrics were checked.
const FLAG_USER_VERIFIED: u8 = 0x04;
/// Flags byte and 32 bit counter appended to a security key signature.
const SK_TRAILER_LEN: usize = 5;

#[derive(Debug, Error)]
pub(super) enum SignatureError {
    #[error("operator keys file cannot be used: {0}")]
    KeysFile(String),
    #[error("malformed SSH signature")]
    Malformed,
    #[error("signing key is not an authorized operator key")]
    UnknownKey,
    #[error("signature verification failed")]
    Invalid,
    #[error("the security key was not touched")]
    NotPresent,
    #[error("the security key did not verify the user (PIN or biometrics)")]
    NotVerified,
}

/// An authorized operator key.
pub(super) struct OperatorKey {
    name: String,
    key: PublicKey,
}

fn is_security_key(key: &KeyData) -> bool {
    matches!(key, KeyData::SkEd25519(_) | KeyData::SkEcdsaSha2NistP256(_))
}

/// Whether the service user could replace the keys file: it owns the file or
/// its directory, or may write into the directory. Root can write anything, so
/// there is nothing to check for it.
#[cfg(unix)]
pub(super) fn service_can_replace(
    euid: u32,
    file_uid: u32,
    directory_uid: u32,
    directory_writable: bool,
) -> bool {
    euid != 0 && (file_uid == euid || directory_uid == euid || directory_writable)
}

#[cfg(unix)]
fn check_permissions(path: &Path, require_protected: bool) -> Result<(), SignatureError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use nix::unistd::{AccessFlags, access, geteuid};

    let failed = |e: std::io::Error| SignatureError::KeysFile(e.to_string());
    let metadata = std::fs::metadata(path).map_err(failed)?;
    if metadata.permissions().mode() & 0o022 != 0 {
        return Err(SignatureError::KeysFile(
            "it must not be writable by group or others".into(),
        ));
    }
    if !require_protected {
        return Ok(());
    }
    // Both the configured path and the one it resolves to: either can be
    // swapped. `access` also reports read-only file systems.
    let resolved = std::fs::canonicalize(path).map_err(failed)?;
    for file in [path, resolved.as_path()] {
        let directory = file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        if service_can_replace(
            geteuid().as_raw(),
            metadata.uid(),
            std::fs::metadata(directory).map_err(failed)?.uid(),
            access(directory, AccessFlags::W_OK).is_ok(),
        ) {
            return Err(SignatureError::KeysFile(
                "the service user must not own it, own its directory or write there".into(),
            ));
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_permissions(_path: &Path, _require_protected: bool) -> Result<(), SignatureError> {
    Ok(())
}

fn parse_operator_keys(content: &str) -> Result<Vec<OperatorKey>, SignatureError> {
    let mut keys: Vec<OperatorKey> = Vec::new();
    for (number, line) in content.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let invalid = |why: &str| SignatureError::KeysFile(format!("line {}: {why}", number + 1));
        let (name, key) = line
            .split_once(char::is_whitespace)
            .ok_or_else(|| invalid("expected `<name> <key type> <base64 key>`"))?;
        let key = PublicKey::from_openssh(key.trim())
            .map_err(|_| invalid("not an OpenSSH public key"))?;
        if !is_security_key(key.key_data()) {
            return Err(invalid("only sk- (FIDO2) keys are accepted"));
        }
        // One key under two names would let one person pass as two.
        if keys.iter().any(|k| k.key.key_data() == key.key_data()) {
            return Err(invalid("key is listed twice"));
        }
        keys.push(OperatorKey {
            name: name.to_string(),
            key,
        });
    }
    if keys.is_empty() {
        return Err(SignatureError::KeysFile("no operator keys".into()));
    }
    Ok(keys)
}

/// Read the operator keys. Called for every verification, so that removing a
/// key takes effect immediately.
pub(super) fn load_operator_keys(
    path: &Path,
    require_protected: bool,
) -> Result<Vec<OperatorKey>, SignatureError> {
    check_permissions(path, require_protected)?;
    let content =
        std::fs::read_to_string(path).map_err(|e| SignatureError::KeysFile(e.to_string()))?;
    parse_operator_keys(&content)
}

/// Verify `armored` over `challenge` and return the signing operator.
/// Whether the key with this `SHA256:...` fingerprint is still an operator key.
pub(super) fn is_listed(keys: &[OperatorKey], fingerprint: &str) -> bool {
    keys.iter()
        .any(|k| k.key.fingerprint(HashAlg::Sha256).to_string() == fingerprint)
}

pub(super) fn verify(
    keys: &[OperatorKey],
    challenge: &str,
    armored: &str,
) -> Result<ApprovedOperator, SignatureError> {
    let signature = SshSig::from_pem(armored.trim()).map_err(|_| SignatureError::Malformed)?;
    let operator = keys
        .iter()
        .find(|k| k.key.key_data() == signature.public_key())
        .ok_or(SignatureError::UnknownKey)?;
    // `ssh-keygen -Y sign` reads the pasted line including its newline.
    operator
        .key
        .verify(
            SIGNATURE_NAMESPACE,
            format!("{challenge}\n").as_bytes(),
            &signature,
        )
        .map_err(|_| SignatureError::Invalid)?;

    // `ssh-key` covers the flags with the signature check but does not
    // enforce them.
    let bytes = signature.signature_bytes();
    let flags = bytes
        .len()
        .checked_sub(SK_TRAILER_LEN)
        .and_then(|i| bytes.get(i))
        .ok_or(SignatureError::Malformed)?;
    if flags & FLAG_USER_PRESENT == 0 {
        return Err(SignatureError::NotPresent);
    }
    if flags & FLAG_USER_VERIFIED == 0 {
        return Err(SignatureError::NotVerified);
    }
    Ok(ApprovedOperator {
        name: operator.name.clone(),
        fingerprint: operator.key.fingerprint(HashAlg::Sha256).to_string(),
    })
}
