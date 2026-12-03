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
// Crypto inventory: TOK-4 (the keys are the peer's; nothing is signed here).
//! # SPIRE trust-bundle keys for JWT-SVID verification (ADR 0036 §5.1)
//!
//! JWT-SVID client assertions are verified against the JWT signing keys of the
//! SPIRE trust domain named in their `sub`, taken from the trust domain's
//! bundle (a JWKS with SPIFFE extensions). **Never** against Keystone's own
//! domain keys: this module has no access to them, and a caller passes the key
//! set it returns straight to
//! [`verify_jwt_svid_assertion`](crate::oauth2_client::verify::verify_jwt_svid_assertion).
//!
//! - [`parse_bundle`] keeps only `use = "jwt-svid"` keys of an acceptable type
//!   and strength, each with a unique `kid`.
//! - [`SpiffeBundleCache`] holds one bundle per configured trust domain,
//!   refreshes it when its refresh interval elapsed (single flight per trust
//!   domain), serves the last good bundle while the source is down for at most
//!   `max_staleness`, and then fails closed.
//! - A `kid` the cached bundle does not hold may trigger one extra refresh, at
//!   most once per [`FORCED_REFRESH_INTERVAL`] per trust domain: the `kid`
//!   comes from an unauthenticated request, so it must never become a way to
//!   make Keystone fetch at will.
//!
//! Where the bytes come from is a [`BundleFetcher`]: [`FileBundleFetcher`]
//! here, an HTTPS fetcher in the server crate. Sources only ever come from
//! configuration, never from a request.
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::jwk::{AlgorithmParameters, Jwk, JwkSet};
use serde::Deserialize;
use thiserror::Error;
use tokio::sync::Mutex;

use openstack_keystone_config::{JwtSvidBundle, JwtSvidBundleSource};

/// Largest bundle document accepted, in bytes.
pub const MAX_BUNDLE_BYTES: usize = 1024 * 1024;

/// Least time between two refreshes forced by an unknown `kid`.
pub const FORCED_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

/// Smallest accepted RSA modulus, in bytes (2048 bits).
const MIN_RSA_MODULUS_BYTES: usize = 256;

/// `use` value SPIFFE gives to JWT-SVID signing keys.
const JWT_SVID_USE: &str = "jwt-svid";

/// Why no key set could be returned.
#[derive(Clone, Debug, Error)]
pub enum BundleError {
    /// The trust domain has no configured bundle.
    #[error("no bundle is configured for trust domain `{0}`")]
    UnknownTrustDomain(String),
    /// The bundle could not be fetched and none is cached within the allowed
    /// staleness.
    #[error("the bundle of trust domain `{0}` is unavailable: {1}")]
    Unavailable(String, String),
    /// The fetched document is not an acceptable bundle.
    #[error("invalid bundle: {0}")]
    Invalid(String),
}

/// Fetches the raw bundle document of a configured source.
#[async_trait]
pub trait BundleFetcher: Send + Sync {
    /// Return the document, at most [`MAX_BUNDLE_BYTES`] long.
    ///
    /// # Errors
    /// A description of the failure; it is logged, never returned to a client.
    async fn fetch(&self, source: &JwtSvidBundleSource) -> Result<Vec<u8>, String>;
}

/// A bundle reduced to what verification needs.
#[derive(Clone, Debug)]
pub struct ParsedBundle {
    /// The JWT-SVID signing keys, each with a unique `kid`.
    pub keys: JwkSet,
    /// `spiffe_refresh_hint`, seconds, when the bundle carries one.
    pub refresh_hint_secs: Option<u64>,
}

#[derive(Deserialize)]
struct RawBundle {
    keys: Vec<serde_json::Value>,
    #[serde(default)]
    spiffe_refresh_hint: Option<u64>,
}

/// Parse a SPIFFE bundle document and keep its JWT-SVID signing keys.
///
/// Keys with another `use` (X.509-SVID keys) are ignored. A JWT key must carry
/// a unique non-empty `kid`, be an RSA key of at least 2048 bits, an EC key or
/// an OKP key; symmetric keys are refused. A JWT key that does not qualify is
/// skipped with a warning, the others are kept.
///
/// # Errors
/// [`BundleError::Invalid`] for malformed JSON or a bundle without any usable
/// JWT key.
pub fn parse_bundle(bytes: &[u8]) -> Result<ParsedBundle, BundleError> {
    let invalid = |msg: String| BundleError::Invalid(msg);
    if bytes.len() > MAX_BUNDLE_BYTES {
        return Err(invalid("the document is too large".into()));
    }
    let raw: RawBundle = serde_json::from_slice(bytes).map_err(|e| invalid(e.to_string()))?;
    let mut keys: Vec<Jwk> = Vec::new();
    for value in raw.keys {
        if value.get("use").and_then(serde_json::Value::as_str) != Some(JWT_SVID_USE) {
            continue;
        }
        match jwt_key(value, &keys) {
            Ok(jwk) => keys.push(jwk),
            // One odd key (for example in a federated bundle) must not stop
            // the good ones from being picked up.
            Err(msg) => tracing::warn!(error = %msg, "ignoring an unusable JWT-SVID bundle key"),
        }
    }
    if keys.is_empty() {
        return Err(invalid(
            "the bundle has no usable JWT-SVID signing key".into(),
        ));
    }
    Ok(ParsedBundle {
        keys: JwkSet { keys },
        refresh_hint_secs: raw.spiffe_refresh_hint,
    })
}

/// Check one `use = "jwt-svid"` key against the keys already taken.
fn jwt_key(value: serde_json::Value, taken: &[Jwk]) -> Result<Jwk, String> {
    let jwk: Jwk = serde_json::from_value(value).map_err(|e| e.to_string())?;
    let kid = jwk
        .common
        .key_id
        .as_deref()
        .filter(|k| !k.is_empty())
        .ok_or_else(|| "a JWT key has no `kid`".to_string())?;
    if taken
        .iter()
        .any(|k| k.common.key_id.as_deref() == Some(kid))
    {
        return Err(format!("duplicate `kid` {kid}"));
    }
    match &jwk.algorithm {
        AlgorithmParameters::RSA(rsa) => {
            let modulus = URL_SAFE_NO_PAD
                .decode(&rsa.n)
                .map_err(|e| format!("RSA modulus of {kid}: {e}"))?;
            // A leading zero byte does not add strength.
            let significant = modulus.iter().skip_while(|b| **b == 0).count();
            if significant < MIN_RSA_MODULUS_BYTES {
                return Err(format!("RSA key {kid} is shorter than 2048 bits"));
            }
        }
        AlgorithmParameters::EllipticCurve(_) | AlgorithmParameters::OctetKeyPair(_) => {}
        // Symmetric keys, and any key type added later, are refused.
        _ => return Err(format!("unsupported key type of {kid}")),
    }
    Ok(jwk)
}

/// Reads the bundle from a file the operator keeps up to date.
#[derive(Clone, Debug, Default)]
pub struct FileBundleFetcher;

#[async_trait]
impl BundleFetcher for FileBundleFetcher {
    async fn fetch(&self, source: &JwtSvidBundleSource) -> Result<Vec<u8>, String> {
        let JwtSvidBundleSource::File(path) = source else {
            return Err("not a file source".into());
        };
        let path = path.clone();
        tokio::task::spawn_blocking(move || {
            use std::io::Read as _;
            let mut file = std::fs::File::open(&path).map_err(|e| e.to_string())?;
            let mut buf = Vec::new();
            // One byte more than the cap, so an oversized file is noticed.
            (&mut file)
                .take(MAX_BUNDLE_BYTES as u64 + 1)
                .read_to_end(&mut buf)
                .map_err(|e| e.to_string())?;
            Ok(buf)
        })
        .await
        .map_err(|e| e.to_string())?
    }
}

/// Source of the current time, replaceable in tests.
type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

struct Cached {
    keys: Arc<JwkSet>,
    fetched_at: Instant,
    next_refresh: Instant,
}

struct Entry {
    source: JwtSvidBundleSource,
    state: Mutex<EntryState>,
}

#[derive(Default)]
struct EntryState {
    cached: Option<Cached>,
    last_forced: Option<Instant>,
    /// The last failed fetch while nothing is cached, and when to try again:
    /// until then callers fail at once instead of each running a fetch.
    failed: Option<(Instant, BundleError)>,
}

/// Timing of a [`SpiffeBundleCache`].
#[derive(Clone, Copy, Debug)]
pub struct BundleCacheConfig {
    /// Longest time between two fetches; a shorter `spiffe_refresh_hint` wins.
    pub refresh_interval: Duration,
    /// How long a bundle is served after its last successful fetch while the
    /// source fails.
    pub max_staleness: Duration,
}

/// Per-trust-domain cache of JWT-SVID signing keys.
pub struct SpiffeBundleCache {
    entries: HashMap<String, Entry>,
    fetcher: Arc<dyn BundleFetcher>,
    config: BundleCacheConfig,
    clock: Clock,
}

impl SpiffeBundleCache {
    /// Cache the `bundles` of `[oauth2] jwt_svid_bundles`.
    pub fn new(
        bundles: &[JwtSvidBundle],
        fetcher: Arc<dyn BundleFetcher>,
        config: BundleCacheConfig,
    ) -> Self {
        Self::with_clock(bundles, fetcher, config, Arc::new(Instant::now))
    }

    fn with_clock(
        bundles: &[JwtSvidBundle],
        fetcher: Arc<dyn BundleFetcher>,
        config: BundleCacheConfig,
        clock: Clock,
    ) -> Self {
        let entries = bundles
            .iter()
            .map(|b| {
                (
                    b.trust_domain.clone(),
                    Entry {
                        source: b.source.clone(),
                        state: Mutex::new(EntryState::default()),
                    },
                )
            })
            .collect();
        Self {
            entries,
            fetcher,
            config,
            clock,
        }
    }

    /// Whether `trust_domain` has a configured bundle. Answers without any
    /// I/O, so a request for another trust domain costs nothing.
    pub fn is_configured(&self, trust_domain: &str) -> bool {
        self.entries.contains_key(trust_domain)
    }

    /// The JWT-SVID keys of `trust_domain`.
    ///
    /// `kid` is the header `kid` of the token being verified. When the cached
    /// bundle lacks it, the bundle is refetched, at most once per
    /// [`FORCED_REFRESH_INTERVAL`], to pick up a rotation.
    ///
    /// # Errors
    /// [`BundleError::UnknownTrustDomain`] for a trust domain that is not
    /// configured; [`BundleError::Unavailable`] when no fresh-enough bundle
    /// exists; [`BundleError::Invalid`] when the first fetch returned garbage.
    pub async fn keys(
        &self,
        trust_domain: &str,
        kid: Option<&str>,
    ) -> Result<Arc<JwkSet>, BundleError> {
        let entry = self
            .entries
            .get(trust_domain)
            .ok_or_else(|| BundleError::UnknownTrustDomain(trust_domain.to_string()))?;
        // The lock is held across the fetch: concurrent callers wait for it
        // and then find the result (single flight).
        let mut state = entry.state.lock().await;
        let now = (self.clock)();

        if state.cached.is_none()
            && let Some((retry_at, err)) = &state.failed
            && now < *retry_at
        {
            return Err(err.clone());
        }
        let due = state.cached.as_ref().is_none_or(|c| now >= c.next_refresh);
        let unknown_kid = kid.is_some_and(|kid| {
            state
                .cached
                .as_ref()
                .is_some_and(|c| c.keys.find(kid).is_none())
        });
        let forced = unknown_kid
            && state
                .last_forced
                .is_none_or(|t| now.saturating_duration_since(t) >= FORCED_REFRESH_INTERVAL);
        if forced {
            state.last_forced = Some(now);
        } else if unknown_kid {
            // Refused for now: make sure the bundle is refetched when the
            // window ends, even if only valid-looking traffic arrives, so a
            // request that spent the slot cannot delay a rotation beyond it.
            if let (Some(last), Some(cached)) = (state.last_forced, state.cached.as_mut()) {
                cached.next_refresh = cached.next_refresh.min(last + FORCED_REFRESH_INTERVAL);
            }
        }
        if due || forced {
            self.refresh(trust_domain, entry, &mut state, now).await?;
        }
        state
            .cached
            .as_ref()
            .map(|c| Arc::clone(&c.keys))
            .ok_or_else(|| {
                BundleError::Unavailable(trust_domain.to_string(), "no bundle loaded".into())
            })
    }

    async fn refresh(
        &self,
        trust_domain: &str,
        entry: &Entry,
        state: &mut EntryState,
        now: Instant,
    ) -> Result<(), BundleError> {
        let fetched = self
            .fetcher
            .fetch(&entry.source)
            .await
            .map_err(|e| BundleError::Unavailable(trust_domain.to_string(), e))
            .and_then(|bytes| parse_bundle(&bytes));
        match fetched {
            Ok(bundle) => {
                let hint = bundle.refresh_hint_secs.map(Duration::from_secs);
                // The hint only shortens the interval, and never below a
                // second, so a hostile or broken bundle cannot make the
                // cache fetch in a loop.
                let wait = hint
                    .map_or(self.config.refresh_interval, |h| {
                        h.min(self.config.refresh_interval)
                    })
                    .max(Duration::from_secs(1));
                state.cached = Some(Cached {
                    keys: Arc::new(bundle.keys),
                    fetched_at: now,
                    next_refresh: now + wait,
                });
                state.failed = None;
                Ok(())
            }
            Err(e) => {
                tracing::warn!(trust_domain, error = %e, "SPIFFE bundle refresh failed");
                match state.cached.as_mut() {
                    Some(cached)
                        if now.saturating_duration_since(cached.fetched_at)
                            <= self.config.max_staleness =>
                    {
                        // Keep serving the last good bundle, and retry no
                        // sooner than the forced-refresh interval.
                        cached.next_refresh = now + FORCED_REFRESH_INTERVAL;
                        Ok(())
                    }
                    _ => {
                        // Too old: fail closed, drop the keys.
                        state.cached = None;
                        state.failed = Some((now + FORCED_REFRESH_INTERVAL, e.clone()));
                        Err(e)
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    use super::*;

    const ES_KEY: &str = r#"{"use":"jwt-svid","kty":"EC","crv":"P-256","kid":"k1",
        "x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#;
    const ES_KEY2: &str = r#"{"use":"jwt-svid","kty":"EC","crv":"P-256","kid":"k2",
        "x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#;
    const X509_KEY: &str = r#"{"use":"x509-svid","kty":"EC","crv":"P-256","kid":"x1",
        "x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}"#;

    fn doc(keys: &[&str], hint: Option<u64>) -> Vec<u8> {
        let hint = hint.map_or(String::new(), |h| format!(r#","spiffe_refresh_hint":{h}"#));
        format!(r#"{{"keys":[{}]{hint}}}"#, keys.join(",")).into_bytes()
    }

    fn rsa_key(kid: &str, modulus_bytes: usize) -> String {
        let n = URL_SAFE_NO_PAD.encode(vec![0xAB; modulus_bytes]);
        format!(r#"{{"use":"jwt-svid","kty":"RSA","kid":"{kid}","n":"{n}","e":"AQAB"}}"#)
    }

    #[test]
    fn parse_keeps_only_jwt_svid_keys() {
        let bundle = parse_bundle(&doc(&[ES_KEY, X509_KEY], Some(60))).unwrap();
        assert_eq!(bundle.keys.keys.len(), 1);
        assert!(bundle.keys.find("k1").is_some());
        assert!(bundle.keys.find("x1").is_none());
        assert_eq!(bundle.refresh_hint_secs, Some(60));
    }

    #[test]
    fn parse_rejects_bad_bundles() {
        let no_kid = ES_KEY.replace(r#""kid":"k1","#, "");
        let oct = r#"{"use":"jwt-svid","kty":"oct","kid":"s","k":"AAAA"}"#;
        let weak = rsa_key("r1", 128);
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("not json", b"nope".to_vec()),
            ("no keys member", b"{}".to_vec()),
            ("empty", doc(&[], None)),
            ("only x509", doc(&[X509_KEY], None)),
            ("missing kid", doc(&[&no_kid], None)),
            ("symmetric", doc(&[oct], None)),
            ("rsa 1024", doc(&[&weak], None)),
            ("too large", vec![b' '; MAX_BUNDLE_BYTES + 1]),
        ];
        for (name, bytes) in cases {
            assert!(
                matches!(parse_bundle(&bytes), Err(BundleError::Invalid(_))),
                "{name}"
            );
        }
        assert!(parse_bundle(&doc(&[&rsa_key("r2", 256)], None)).is_ok());
    }

    #[test]
    fn parse_skips_an_unusable_key_and_keeps_the_others() {
        let weak = rsa_key("r1", 128);
        let bundle = parse_bundle(&doc(&[&weak, ES_KEY, ES_KEY], None)).unwrap();
        // The weak key and the second `k1` are dropped.
        assert_eq!(bundle.keys.keys.len(), 1);
        assert!(bundle.keys.find("k1").is_some());
        assert!(bundle.keys.find("r1").is_none());
    }

    struct FakeFetcher {
        calls: AtomicUsize,
        reply: StdMutex<Result<Vec<u8>, String>>,
    }

    impl FakeFetcher {
        fn new(reply: Result<Vec<u8>, String>) -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
                reply: StdMutex::new(reply),
            })
        }
        fn set(&self, reply: Result<Vec<u8>, String>) {
            *self.reply.lock().unwrap() = reply;
        }
        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl BundleFetcher for FakeFetcher {
        async fn fetch(&self, _: &JwtSvidBundleSource) -> Result<Vec<u8>, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.reply.lock().unwrap().clone()
        }
    }

    struct Fixture {
        cache: SpiffeBundleCache,
        fetcher: Arc<FakeFetcher>,
        offset: Arc<AtomicU64>,
    }

    impl Fixture {
        fn new(reply: Result<Vec<u8>, String>) -> Self {
            let fetcher = FakeFetcher::new(reply);
            let base = Instant::now();
            let offset = Arc::new(AtomicU64::new(0));
            let o = Arc::clone(&offset);
            let cache = SpiffeBundleCache::with_clock(
                &[JwtSvidBundle {
                    trust_domain: "td".into(),
                    source: JwtSvidBundleSource::File("/unused".into()),
                }],
                fetcher.clone(),
                BundleCacheConfig {
                    refresh_interval: Duration::from_secs(300),
                    max_staleness: Duration::from_secs(3600),
                },
                Arc::new(move || base + Duration::from_secs(o.load(Ordering::SeqCst))),
            );
            Self {
                cache,
                fetcher,
                offset,
            }
        }
        fn advance(&self, secs: u64) {
            self.offset.fetch_add(secs, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn unknown_trust_domain_does_no_io() {
        let f = Fixture::new(Ok(doc(&[ES_KEY], None)));
        assert!(!f.cache.is_configured("other"));
        assert!(matches!(
            f.cache.keys("other", Some("k1")).await,
            Err(BundleError::UnknownTrustDomain(_))
        ));
        assert_eq!(f.fetcher.calls(), 0);
    }

    #[tokio::test]
    async fn caches_until_the_interval_and_honours_a_shorter_hint() {
        let f = Fixture::new(Ok(doc(&[ES_KEY], None)));
        f.cache.keys("td", Some("k1")).await.unwrap();
        f.advance(299);
        f.cache.keys("td", Some("k1")).await.unwrap();
        assert_eq!(f.fetcher.calls(), 1);
        f.advance(1);
        f.cache.keys("td", Some("k1")).await.unwrap();
        assert_eq!(f.fetcher.calls(), 2);

        // A hint of 10s shortens the interval; a hint above it does not
        // lengthen it.
        f.fetcher.set(Ok(doc(&[ES_KEY], Some(10))));
        f.advance(300);
        f.cache.keys("td", Some("k1")).await.unwrap();
        let calls = f.fetcher.calls();
        f.advance(10);
        f.cache.keys("td", Some("k1")).await.unwrap();
        assert_eq!(f.fetcher.calls(), calls + 1);
        f.fetcher.set(Ok(doc(&[ES_KEY], Some(86400))));
        f.advance(10);
        f.cache.keys("td", Some("k1")).await.unwrap();
        f.advance(300);
        f.cache.keys("td", Some("k1")).await.unwrap();
        assert_eq!(f.fetcher.calls(), calls + 3);
    }

    #[tokio::test]
    async fn unknown_kid_refetches_at_most_once_per_interval() {
        let f = Fixture::new(Ok(doc(&[ES_KEY], None)));
        f.cache.keys("td", Some("k1")).await.unwrap();
        assert_eq!(f.fetcher.calls(), 1);

        // Rotation: the bundle now also holds k2 and the token names it.
        f.fetcher.set(Ok(doc(&[ES_KEY, ES_KEY2], None)));
        f.advance(1);
        let keys = f.cache.keys("td", Some("k2")).await.unwrap();
        assert!(keys.find("k2").is_some());
        assert_eq!(f.fetcher.calls(), 2);

        // A flood of tokens naming a kid nobody has: the rotation fetch used
        // this window, so nothing more is fetched until it passes.
        for _ in 0..50 {
            f.cache.keys("td", Some("attacker")).await.unwrap();
        }
        assert_eq!(f.fetcher.calls(), 2);
        f.advance(29);
        f.cache.keys("td", Some("attacker")).await.unwrap();
        assert_eq!(f.fetcher.calls(), 2);
        f.advance(1);
        for _ in 0..50 {
            f.cache.keys("td", Some("attacker")).await.unwrap();
        }
        assert_eq!(f.fetcher.calls(), 3);
    }

    #[tokio::test]
    async fn serves_stale_then_fails_closed() {
        let f = Fixture::new(Ok(doc(&[ES_KEY], None)));
        f.cache.keys("td", Some("k1")).await.unwrap();
        f.fetcher.set(Err("connection refused".into()));

        // Source down, within staleness: the last good bundle is served.
        f.advance(300);
        assert!(f.cache.keys("td", Some("k1")).await.is_ok());
        f.advance(3000);
        assert!(f.cache.keys("td", Some("k1")).await.is_ok());

        // Past `max_staleness` since the last success: refused.
        f.advance(600);
        assert!(matches!(
            f.cache.keys("td", Some("k1")).await,
            Err(BundleError::Unavailable(..))
        ));
        // And it stays refused until a fetch succeeds again.
        assert!(f.cache.keys("td", Some("k1")).await.is_err());
        f.fetcher.set(Ok(doc(&[ES_KEY], None)));
        f.advance(30);
        assert!(f.cache.keys("td", Some("k1")).await.is_ok());
    }

    #[tokio::test]
    async fn a_garbage_refresh_keeps_the_good_bundle_and_a_garbage_first_fetch_fails() {
        let f = Fixture::new(Ok(b"garbage".to_vec()));
        assert!(matches!(
            f.cache.keys("td", Some("k1")).await,
            Err(BundleError::Invalid(_))
        ));

        f.fetcher.set(Ok(doc(&[ES_KEY], None)));
        f.advance(30);
        f.cache.keys("td", Some("k1")).await.unwrap();
        // A bundle with no JWT keys must not replace the good one.
        f.fetcher.set(Ok(doc(&[X509_KEY], None)));
        f.advance(300);
        let keys = f.cache.keys("td", Some("k1")).await.unwrap();
        assert!(keys.find("k1").is_some());
    }

    #[tokio::test]
    async fn a_failing_source_is_not_refetched_by_every_caller() {
        let f = Fixture::new(Err("connection refused".into()));
        for _ in 0..20 {
            assert!(matches!(
                f.cache.keys("td", Some("k1")).await,
                Err(BundleError::Unavailable(..))
            ));
        }
        assert_eq!(f.fetcher.calls(), 1);
        // The next attempt waits for the retry window, then succeeds.
        f.fetcher.set(Ok(doc(&[ES_KEY], None)));
        f.advance(29);
        assert!(f.cache.keys("td", Some("k1")).await.is_err());
        assert_eq!(f.fetcher.calls(), 1);
        f.advance(1);
        assert!(f.cache.keys("td", Some("k1")).await.is_ok());
        assert_eq!(f.fetcher.calls(), 2);
    }

    #[tokio::test]
    async fn a_refused_unknown_kid_is_refetched_when_the_window_ends() {
        let f = Fixture::new(Ok(doc(&[ES_KEY], None)));
        f.cache.keys("td", Some("k1")).await.unwrap();
        // An unknown kid spends the forced-refresh slot.
        f.advance(1);
        f.cache.keys("td", Some("bogus")).await.unwrap();
        assert_eq!(f.fetcher.calls(), 2);
        // The key rotates; a request in the window cannot force a fetch, but
        // the first request after it refetches even with a known kid.
        f.fetcher.set(Ok(doc(&[ES_KEY, ES_KEY2], None)));
        f.advance(5);
        f.cache.keys("td", Some("k2")).await.unwrap();
        assert_eq!(f.fetcher.calls(), 2);
        f.advance(25);
        let keys = f.cache.keys("td", Some("k1")).await.unwrap();
        assert!(keys.find("k2").is_some());
        assert_eq!(f.fetcher.calls(), 3);
    }

    #[tokio::test]
    async fn concurrent_callers_share_one_fetch() {
        let f = Arc::new(Fixture::new(Ok(doc(&[ES_KEY], None))));
        let mut tasks = Vec::new();
        for _ in 0..20 {
            let f = Arc::clone(&f);
            tasks.push(tokio::spawn(async move {
                f.cache.keys("td", Some("k1")).await.is_ok()
            }));
        }
        for t in tasks {
            assert!(t.await.unwrap());
        }
        assert_eq!(f.fetcher.calls(), 1);
    }

    #[tokio::test]
    async fn file_fetcher_reads_and_caps() {
        use std::io::Write as _;
        let fetcher = FileBundleFetcher;
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(&doc(&[ES_KEY], None)).unwrap();
        let src = JwtSvidBundleSource::File(file.path().to_path_buf());
        assert!(parse_bundle(&fetcher.fetch(&src).await.unwrap()).is_ok());

        let mut big = tempfile::NamedTempFile::new().unwrap();
        big.write_all(&vec![b' '; MAX_BUNDLE_BYTES + 10]).unwrap();
        let src = JwtSvidBundleSource::File(big.path().to_path_buf());
        let bytes = fetcher.fetch(&src).await.unwrap();
        assert!(bytes.len() > MAX_BUNDLE_BYTES);
        assert!(parse_bundle(&bytes).is_err());

        let missing = JwtSvidBundleSource::File("/nonexistent/bundle.json".into());
        assert!(fetcher.fetch(&missing).await.is_err());
        let url = JwtSvidBundleSource::Url("https://x".into());
        assert!(fetcher.fetch(&url).await.is_err());
    }
}
