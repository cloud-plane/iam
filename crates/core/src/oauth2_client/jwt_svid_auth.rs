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
// Crypto inventory: TOK-4 (verification of the assertion), TOK-5 (replay id).
//! # JWT-SVID client authentication (ADR 0036 §5.1)
//!
//! Authenticates a service client that presents a SPIRE JWT-SVID as the
//! RFC 7523 `client_assertion`. This module only proves **which SPIFFE ID**
//! signed the assertion; whether that ID belongs to the client is decided by
//! the caller with the same §3.1 matcher as for an X.509-SVID.
//!
//! The RFC 7523 deviation of the ADR applies: `sub` is the workload's SPIFFE
//! ID, not the `client_id`, and the signature is checked against the JWKS
//! bundle of the trust domain named in `sub`, never against Keystone's own
//! domain keys.
//!
//! The two steps are separate on purpose:
//!
//! 1. [`JwtSvidRuntime::verify`]: pick the bundle from the (still unverified)
//!    `sub`, verify signature, audience, issuer and lifetime.
//! 2. [`JwtSvidRuntime::record`]: remember the assertion so it cannot be used
//!    again. The caller runs it **after** the SPIFFE ID matched a client and
//!    **before** the grant is evaluated (ADR 0044 §5): recording earlier lets
//!    anyone with a valid signature fill the store, and recording later leaves
//!    a usable assertion behind when a grant check fails.
use std::str::FromStr as _;

use jsonwebtoken::{Algorithm, decode_header};
use thiserror::Error;

use openstack_keystone_config::Oauth2Provider;

use super::assertion_replay::AssertionReplayCache;
use super::verify::{SubjectTokenValidationProfile, verify_jwt_svid_assertion};
use crate::common::SpiffeId;
use crate::single_use::SingleUseError;
use crate::spiffe_bundle::{BundleError, SpiffeBundleCache};

/// Longest assertion accepted, in bytes. A JWT-SVID is a few hundred bytes;
/// the limit keeps a hostile body from reaching the parser.
pub const MAX_ASSERTION_LEN: usize = 8 * 1024;

/// `client_assertion_type` of RFC 7523 §2.2.
pub const CLIENT_ASSERTION_TYPE_JWT_BEARER: &str =
    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// Why an assertion did not authenticate a SPIFFE ID.
#[derive(Debug, Error)]
pub enum JwtSvidAuthError {
    /// The assertion is not acceptable: malformed, wrong trust domain,
    /// signature, audience, issuer or lifetime. The reason is for the log; the
    /// client only learns `invalid_client`.
    #[error("invalid client assertion: {0}")]
    Invalid(String),
    /// This assertion was already used (`invalid_client`).
    #[error("client assertion was already used")]
    Replayed,
    /// The bundle or the replay store cannot answer, or a bound was reached
    /// (`503` with `Retry-After`). Never degrades to accepting the assertion.
    #[error("client assertion check unavailable: {0}")]
    Unavailable(String),
}

/// An assertion whose signature and claims verified. It authenticates no
/// client yet and is not recorded.
#[derive(Clone, Debug)]
pub struct VerifiedJwtSvid {
    /// The workload's SPIFFE ID (`sub`).
    pub svid: SpiffeId,
    /// `exp` of the assertion.
    pub exp: i64,
    token: String,
}

/// Settings and state of JWT-SVID client authentication.
pub struct JwtSvidRuntime {
    audience: String,
    issuers: Vec<String>,
    algorithms: Vec<Algorithm>,
    bundles: SpiffeBundleCache,
    replay: AssertionReplayCache,
}

impl JwtSvidRuntime {
    /// Build the runtime from `[oauth2]` settings and its two stores.
    ///
    /// Returns `Ok(None)` when `jwt_svid_audience` is unset: JWT-SVID client
    /// authentication is then off.
    ///
    /// # Errors
    /// A `jwt_svid_algorithms` entry that is not a JWS algorithm name.
    pub fn from_config(
        config: &Oauth2Provider,
        bundles: SpiffeBundleCache,
        replay: AssertionReplayCache,
    ) -> Result<Option<Self>, String> {
        let Some(audience) = config.jwt_svid_audience.clone() else {
            return Ok(None);
        };
        let algorithms = config
            .jwt_svid_algorithms
            .iter()
            .map(|a| Algorithm::from_str(a).map_err(|e| format!("{a}: {e}")))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Some(Self {
            audience,
            issuers: config.jwt_svid_issuers.clone(),
            algorithms,
            bundles,
            replay,
        }))
    }

    fn profile(&self) -> SubjectTokenValidationProfile {
        let profile =
            SubjectTokenValidationProfile::jwt_svid_client_assertion(&self.issuers, &self.audience);
        if self.algorithms.is_empty() {
            profile
        } else {
            profile.with_allowed_algorithms(&self.algorithms)
        }
    }

    /// Verify `assertion` (step 1).
    ///
    /// # Errors
    /// [`JwtSvidAuthError::Invalid`] for anything wrong with the assertion,
    /// [`JwtSvidAuthError::Unavailable`] when the trust-domain bundle cannot be
    /// had.
    pub async fn verify(&self, assertion: &str) -> Result<VerifiedJwtSvid, JwtSvidAuthError> {
        let invalid = |msg: &str| JwtSvidAuthError::Invalid(msg.to_string());
        if assertion.is_empty() || assertion.len() > MAX_ASSERTION_LEN {
            return Err(invalid("assertion size"));
        }
        // The trust domain only selects the bundle; nothing read here is
        // trusted until the signature verified against that bundle.
        let unverified = unverified_subject(assertion).ok_or_else(|| invalid("no sub"))?;
        let claimed =
            SpiffeId::new(&unverified).ok_or_else(|| invalid("sub is not a SPIFFE ID"))?;
        let trust_domain = claimed.trust_domain_name();
        if !self.bundles.is_configured(trust_domain) {
            return Err(invalid("trust domain is not configured"));
        }
        let kid = decode_header(assertion)
            .map_err(|e| JwtSvidAuthError::Invalid(e.to_string()))?
            .kid;
        let keys = self
            .bundles
            .keys(trust_domain, kid.as_deref())
            .await
            .map_err(|e| match e {
                BundleError::UnknownTrustDomain(_) => invalid("trust domain is not configured"),
                other => JwtSvidAuthError::Unavailable(other.to_string()),
            })?;
        let claims = verify_jwt_svid_assertion(assertion, &keys, &self.profile())
            .map_err(|e| JwtSvidAuthError::Invalid(e.to_string()))?;
        // The verified `sub` is the one the bundle was chosen for.
        if claims.sub != unverified {
            return Err(invalid("sub changed"));
        }
        Ok(VerifiedJwtSvid {
            svid: claimed,
            exp: claims.exp,
            token: assertion.to_string(),
        })
    }

    /// Record `verified` so it cannot be used again (step 2).
    ///
    /// # Errors
    /// [`JwtSvidAuthError::Replayed`] on a second use;
    /// [`JwtSvidAuthError::Unavailable`] when the store fails or a bound is
    /// reached.
    pub async fn record(&self, verified: &VerifiedJwtSvid) -> Result<(), JwtSvidAuthError> {
        let now = chrono::Utc::now().timestamp();
        self.replay
            .check_and_insert_jwt_svid(
                verified.svid.trust_domain_name(),
                &verified.token,
                verified.exp,
                now,
            )
            .await
            .map_err(|e| match e {
                SingleUseError::Replayed => JwtSvidAuthError::Replayed,
                // The profile limits `exp`, so these mean a bug or an
                // exhausted store, never a client mistake.
                other => JwtSvidAuthError::Unavailable(other.to_string()),
            })
    }

    /// Drop expired replay entries; for a periodic background task.
    ///
    /// # Errors
    /// [`SingleUseError::Unavailable`] when the store fails.
    pub async fn cleanup(&self) -> Result<(), SingleUseError> {
        self.replay.cleanup(chrono::Utc::now().timestamp()).await
    }
}

/// The `sub` claim of `token`, read without verifying anything.
fn unverified_subject(token: &str) -> Option<String> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    let payload = token.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    value.get("sub")?.as_str().map(str::to_string)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use async_trait::async_trait;
    use jsonwebtoken::jwk::JwkSet;
    use jsonwebtoken::{EncodingKey, Header, encode};
    use openstack_keystone_config::{JwtSvidBundle, JwtSvidBundleSource};
    use openstack_keystone_key_repository::asymmetric::{
        ActiveKeys, SigningAlgorithm, generate_keypair, to_encoding_key,
    };

    use super::*;
    use crate::oauth2_client::assertion_replay::AssertionReplayLimits;
    use crate::oauth2_key::jwks::active_keys_to_jwk_set;
    use crate::spiffe_bundle::{BundleCacheConfig, BundleFetcher};

    const AUD: &str = "keystone-oauth2";
    const SVID: &str = "spiffe://td.example/service/heat-engine/host/h1";

    struct Keys {
        kid: String,
        encoding: EncodingKey,
        bundle: Vec<u8>,
    }

    fn keys() -> Keys {
        openstack_keystone_jwt_crypto::install().unwrap();
        let material = generate_keypair(SigningAlgorithm::Es256).unwrap();
        let encoding = to_encoding_key(&material).unwrap();
        let jwks: JwkSet = active_keys_to_jwk_set(&ActiveKeys {
            primary: material.clone(),
            previous: None,
        })
        .unwrap();
        // A SPIFFE bundle marks its JWT keys with `use: jwt-svid`.
        let mut doc = serde_json::to_value(&jwks).unwrap();
        for key in doc["keys"].as_array_mut().unwrap() {
            key["use"] = "jwt-svid".into();
        }
        Keys {
            kid: material.kid,
            encoding,
            bundle: serde_json::to_vec(&doc).unwrap(),
        }
    }

    struct Static(Vec<u8>);

    #[async_trait]
    impl BundleFetcher for Static {
        async fn fetch(&self, _: &JwtSvidBundleSource) -> Result<Vec<u8>, String> {
            Ok(self.0.clone())
        }
    }

    fn runtime(k: &Keys, issuers: &[&str]) -> JwtSvidRuntime {
        let bundles = SpiffeBundleCache::new(
            &[JwtSvidBundle {
                trust_domain: "td.example".into(),
                source: JwtSvidBundleSource::File("/unused".into()),
            }],
            Arc::new(Static(k.bundle.clone())),
            BundleCacheConfig {
                refresh_interval: Duration::from_secs(300),
                max_staleness: Duration::from_secs(3600),
            },
        );
        let replay = AssertionReplayCache::local(AssertionReplayLimits {
            max_per_issuer: 100,
            max_per_domain: 100,
            max_total: 100,
        });
        let config = Oauth2Provider {
            jwt_svid_audience: Some(AUD.into()),
            jwt_svid_issuers: issuers.iter().map(|s| (*s).to_string()).collect(),
            ..Default::default()
        };
        JwtSvidRuntime::from_config(&config, bundles, replay)
            .unwrap()
            .unwrap()
    }

    fn token(k: &Keys, claims: &serde_json::Value) -> String {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(k.kid.clone());
        encode(&header, claims, &k.encoding).unwrap()
    }

    fn claims(sub: &str) -> serde_json::Value {
        let now = chrono::Utc::now().timestamp();
        serde_json::json!({ "sub": sub, "aud": [AUD], "iat": now, "exp": now + 300 })
    }

    #[tokio::test]
    async fn verifies_a_spire_shaped_assertion() {
        let k = keys();
        let rt = runtime(&k, &[]);
        let verified = rt.verify(&token(&k, &claims(SVID))).await.unwrap();
        assert_eq!(verified.svid.as_str(), SVID);
    }

    #[tokio::test]
    async fn off_without_an_audience() {
        let k = keys();
        let rt = runtime(&k, &[]);
        let none = JwtSvidRuntime::from_config(
            &Oauth2Provider::default(),
            SpiffeBundleCache::new(
                &[],
                Arc::new(Static(vec![])),
                BundleCacheConfig {
                    refresh_interval: Duration::from_secs(300),
                    max_staleness: Duration::from_secs(3600),
                },
            ),
            AssertionReplayCache::local(AssertionReplayLimits {
                max_per_issuer: 1,
                max_per_domain: 1,
                max_total: 1,
            }),
        )
        .unwrap();
        assert!(none.is_none());
        drop(rt);
    }

    #[tokio::test]
    async fn rejects_what_is_not_a_valid_assertion() {
        let k = keys();
        let rt = runtime(&k, &[]);
        let now = chrono::Utc::now().timestamp();
        let mut wrong_aud = claims(SVID);
        wrong_aud["aud"] = serde_json::json!(["other"]);
        let mut stock_ttl = claims(SVID);
        stock_ttl["exp"] = (now + 3600).into();
        let other_td = claims("spiffe://other.example/service/x");
        let not_spiffe = claims("user-1");
        for (name, tok) in [
            ("wrong audience", token(&k, &wrong_aud)),
            ("1h ttl", token(&k, &stock_ttl)),
            ("unconfigured trust domain", token(&k, &other_td)),
            ("sub is not a SPIFFE ID", token(&k, &not_spiffe)),
            ("garbage", "not.a.jwt".to_string()),
            ("empty", String::new()),
            ("too long", "a".repeat(MAX_ASSERTION_LEN + 1)),
        ] {
            assert!(
                matches!(rt.verify(&tok).await, Err(JwtSvidAuthError::Invalid(_))),
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn rejects_a_token_signed_by_another_key() {
        let k = keys();
        let rt = runtime(&k, &[]);
        // Same kid, other key material: a forged assertion.
        let mut forged = keys();
        forged.kid = k.kid.clone();
        assert!(matches!(
            rt.verify(&token(&forged, &claims(SVID))).await,
            Err(JwtSvidAuthError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn issuer_allowlist_applies_when_iss_is_present() {
        let k = keys();
        let rt = runtime(&k, &["https://spire.example"]);
        let mut c = claims(SVID);
        assert!(rt.verify(&token(&k, &c)).await.is_ok());
        c["iss"] = "https://spire.example".into();
        assert!(rt.verify(&token(&k, &c)).await.is_ok());
        c["iss"] = "https://evil.example".into();
        assert!(matches!(
            rt.verify(&token(&k, &c)).await,
            Err(JwtSvidAuthError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn record_refuses_a_second_use_even_with_a_new_signature() {
        let k = keys();
        let rt = runtime(&k, &[]);
        let c = claims(SVID);
        let first = rt.verify(&token(&k, &c)).await.unwrap();
        rt.record(&first).await.unwrap();
        assert!(matches!(
            rt.record(&first).await,
            Err(JwtSvidAuthError::Replayed)
        ));
        // ECDSA signatures are randomized: signing the same claims again
        // gives another, equally valid, token. It is the same assertion.
        let again = rt.verify(&token(&k, &c)).await.unwrap();
        assert!(matches!(
            rt.record(&again).await,
            Err(JwtSvidAuthError::Replayed)
        ));
        // Verifying alone records nothing.
        let other = rt
            .verify(&token(&k, &claims("spiffe://td.example/service/b")))
            .await
            .unwrap();
        rt.record(&other).await.unwrap();
    }
}
