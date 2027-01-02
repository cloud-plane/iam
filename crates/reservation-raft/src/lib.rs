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

//! # Mesh-wide name reservations
//!
//! The reservation group of ADR 0045 section 4: a dedicated Raft group with
//! one voter per authority whose state machine holds only reservations
//! `(kind, value) -> (authority, reference)`. A claim commits if the value is
//! free and otherwise fails with the holder.
//!
//! The store runs on any [`StorageApi`]; production wires it to the second
//! Raft group of the process (`init_reservation_storage`), never to the
//! authority core, so the group shares no log, DEK or keyspace with it.
//!
//! ## Lifecycle
//!
//! A claim commits as [`ReservationState::Pending`]. The home confirms it once
//! the registry record is published. [`ReservationStore::reconcile`] runs at
//! start and on a timer: it confirms the pending claims whose record exists
//! and releases the rest, so a crash between claim and publication does not
//! hold a name forever. Only the holder releases, on deletion of the domain
//! or role. A rename claims the new name as a pending reservation and keeps
//! the old name held; confirming the new name releases the old one in the same
//! entry, and releasing the unconfirmed new name leaves the old one, so a
//! rename that is not published never frees the name still in use.
//!
//! ## Values
//!
//! Domain names and role names are compared after Unicode NFKC normalization
//! and lowercasing, with runs of whitespace collapsed to one space and the
//! ends trimmed. Control characters and invisible format characters (zero
//! width, bidirectional controls, variation selectors, tags) are refused. An
//! authority base URL is parsed: it must be `http` or `https` with a host and
//! no userinfo, query or fragment; the scheme and host are lowercased, the
//! host is in punycode without a trailing dot, the default port and trailing
//! slashes are dropped, and the path keeps its case. A value that is empty or
//! longer than [`MAX_VALUE_LEN`] is invalid. The reservation keeps the value
//! as it was claimed.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;
use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};
use url::Url;

use openstack_keystone_distributed_storage::{
    ApiStoreError, Metadata, Mutation, StorageApi, StoreDataEnvelope, require_no_conflict,
};

/// Keyspace of the reservations.
pub const KEYSPACE: &str = "reservation";

/// Longest reserved value, in bytes.
pub const MAX_VALUE_LEN: usize = 255;

/// What is reserved.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReservationKind {
    /// A domain id.
    DomainId,
    /// A domain name.
    DomainName,
    /// A global role name.
    RoleName,
    /// The base URL of an authority; derives its issuers.
    AuthorityUrl,
}

impl ReservationKind {
    /// Prefix of the storage key.
    fn tag(self) -> &'static str {
        match self {
            Self::DomainId => "domain_id",
            Self::DomainName => "domain_name",
            Self::RoleName => "role_name",
            Self::AuthorityUrl => "authority_url",
        }
    }

    /// The value as it is compared.
    fn normalize(self, value: &str) -> Result<String, ReservationError> {
        let invalid = || ReservationError::InvalidValue(value.to_string());
        if value.len() > MAX_VALUE_LEN || value.chars().any(is_unsafe_char) {
            return Err(invalid());
        }
        let normalized = match self {
            Self::DomainId => value.trim().to_string(),
            Self::DomainName | Self::RoleName => fold_name(value),
            Self::AuthorityUrl => canonical_url(value).ok_or_else(invalid)?,
        };
        // Normalizing can lengthen a value, empty it or produce what is
        // refused.
        if normalized.is_empty()
            || normalized.len() > MAX_VALUE_LEN
            || normalized.chars().any(is_unsafe_char)
        {
            return Err(invalid());
        }
        Ok(normalized)
    }
}

/// Control, format, surrogate, private-use and unassigned characters, the
/// default-ignorable code points and the blank Braille pattern: what makes
/// two names that look alike differ, or a name look empty.
fn is_unsafe_char(c: char) -> bool {
    matches!(
        c.general_category(),
        GeneralCategory::Control
            | GeneralCategory::Format
            | GeneralCategory::Surrogate
            | GeneralCategory::PrivateUse
            | GeneralCategory::Unassigned
    ) || matches!(
        c,
        // Default_Ignorable_Code_Point that are not in Cf.
        '\u{34f}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{ffa0}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0100}'..='\u{e01ef}'
            // Blank Braille pattern.
            | '\u{2800}'
    )
}

/// A name as it is compared: NFKC, lowercase, whitespace collapsed.
fn fold_name(value: &str) -> String {
    let folded: String = value
        .nfkc()
        .collect::<String>()
        .to_lowercase()
        .nfkc()
        .collect();
    folded.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The canonical form of an authority base URL, or `None` if it is not one.
fn canonical_url(value: &str) -> Option<String> {
    let url = Url::parse(value.trim()).ok()?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    let host = url.host_str()?.trim_end_matches('.');
    if host.is_empty() {
        return None;
    }
    // `port()` is `None` for the default port of the scheme.
    let port = url.port().map(|p| format!(":{p}")).unwrap_or_default();
    let path = normalize_path(url.path())?;
    let path = path.trim_end_matches('/');
    Some(format!("{}://{host}{port}{path}", url.scheme()))
}

/// The path with the percent-escapes of RFC 3986 section 6.2.2: escapes of
/// unreserved characters are decoded and the hex of the others is uppercase.
/// `None` for an escape that is not two hex digits.
fn normalize_path(path: &str) -> Option<String> {
    let bytes = path.as_bytes();
    let mut out = String::with_capacity(path.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = path.get(i + 1..i + 3)?;
            let byte = u8::from_str_radix(hex, 16).ok()?;
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
                out.push(char::from(byte));
            } else {
                out.push_str(&format!("%{byte:02X}"));
            }
            i += 3;
        } else {
            out.push(char::from(bytes[i]));
            i += 1;
        }
    }
    Some(out)
}

/// Where a reservation is in its lifecycle.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReservationState {
    /// Claimed; the registry record is not published yet.
    Pending,
    /// The registry record is published.
    Confirmed,
}

/// What a holder asks for.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Claim {
    /// What is reserved.
    pub kind: ReservationKind,
    /// The value, as the holder spells it.
    pub value: String,
    /// The holding authority.
    pub authority: String,
    /// Names the domain, role or authority record the value belongs to.
    pub reference: String,
}

/// A stored reservation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Reservation {
    /// What is reserved.
    pub kind: ReservationKind,
    /// The value, as it was claimed.
    pub value: String,
    /// The holding authority.
    pub authority: String,
    /// The record the value belongs to.
    pub reference: String,
    /// Lifecycle state.
    pub state: ReservationState,
    /// The name this one replaces, held until this one is confirmed.
    pub renamed_from: Option<String>,
    /// When the value was claimed (or renamed to), seconds since the epoch.
    pub claimed_at: i64,
}

/// Reservation failures.
#[derive(Debug, thiserror::Error)]
pub enum ReservationError {
    /// The value is held by another claim.
    #[error("{} {:?} is held by authority {}", .0.kind.tag(), .0.value, .0.authority)]
    Held(Box<Reservation>),

    /// A concurrent change won; read again and retry.
    #[error("concurrent change of a reservation")]
    Conflict,

    /// The reservation is held by another authority.
    #[error("reservation is held by authority {0}")]
    NotHolder(String),

    /// The reservation is itself the target of a rename that is not
    /// confirmed yet.
    #[error("a rename of this reservation is pending")]
    RenamePending,

    /// There is no such reservation.
    #[error("no such reservation")]
    NotFound,

    /// The value is empty, too long or has control characters.
    #[error("invalid value {0:?}")]
    InvalidValue(String),

    /// The record lookup of the reconciler failed.
    #[error("record lookup failed: {0}")]
    Lookup(String),

    /// The group could not be read or written.
    #[error(transparent)]
    Store(#[from] ApiStoreError),
}

/// Reservations of mesh-wide names.
#[async_trait]
pub trait ReservationBackend: Send + Sync {
    /// Claims a value. Claiming again with the same authority and reference
    /// returns the existing reservation, so a retry after a timeout is safe.
    async fn claim(&self, claim: &Claim) -> Result<Reservation, ReservationError>;

    /// The reservation of a value, if any.
    async fn get(
        &self,
        kind: ReservationKind,
        value: &str,
    ) -> Result<Option<Reservation>, ReservationError>;

    /// Marks a pending claim as confirmed. Only the holder confirms. If the
    /// claim came from a rename, the old name is released in the same entry.
    async fn confirm(
        &self,
        kind: ReservationKind,
        value: &str,
        authority: &str,
    ) -> Result<Reservation, ReservationError>;

    /// Releases a reservation. Only the holder releases; releasing a value
    /// nobody holds is [`ReservationError::NotFound`].
    async fn release(
        &self,
        kind: ReservationKind,
        value: &str,
        authority: &str,
    ) -> Result<(), ReservationError>;

    /// Claims `to` as a pending reservation that replaces `from`, both of the
    /// same kind and `from` held by `authority`. `from` stays held until `to`
    /// is confirmed, and is released with it; releasing `to` leaves `from`.
    /// A change of the spelling only, such as the case, is made in place.
    /// Renaming again with the same arguments returns the pending claim.
    async fn rename(
        &self,
        kind: ReservationKind,
        from: &str,
        to: &str,
        authority: &str,
    ) -> Result<Reservation, ReservationError>;

    /// All reservations of an authority.
    async fn list_by_authority(
        &self,
        authority: &str,
    ) -> Result<Vec<Reservation>, ReservationError>;
}

/// The registry side of the reconciler: whether the record a reservation
/// stands for was published.
#[async_trait]
pub trait RecordLookup: Send + Sync {
    /// Whether the record exists.
    async fn exists(&self, reservation: &Reservation) -> Result<bool, String>;
}

/// What a [`ReservationStore::reconcile`] pass did.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReconcileReport {
    /// Pending claims confirmed.
    pub confirmed: usize,
    /// Pending claims released.
    pub released: usize,
    /// Pending claims younger than the grace period, left alone.
    pub waiting: usize,
}

/// [`ReservationBackend`] on a Raft group's storage.
#[derive(Clone)]
pub struct ReservationStore {
    storage: Arc<dyn StorageApi>,
}

impl ReservationStore {
    /// A store on the storage of the reservation group.
    pub fn new(storage: Arc<dyn StorageApi>) -> Self {
        Self { storage }
    }

    fn key(kind: ReservationKind, value: &str) -> Result<String, ReservationError> {
        Ok(format!("{}:{}", kind.tag(), kind.normalize(value)?))
    }

    /// The reservation with the revision it was read at.
    async fn read(
        &self,
        kind: ReservationKind,
        value: &str,
    ) -> Result<Option<StoreDataEnvelope<Reservation>>, ReservationError> {
        let key = Self::key(kind, value)?;
        match self
            .storage
            .get_by_key(key.as_bytes(), Some(KEYSPACE))
            .await?
        {
            Some(envelope) => Ok(Some(envelope.try_deserialize::<Reservation>()?)),
            None => Ok(None),
        }
    }

    /// The reservation, if `authority` holds it.
    async fn held_by(
        &self,
        kind: ReservationKind,
        value: &str,
        authority: &str,
    ) -> Result<StoreDataEnvelope<Reservation>, ReservationError> {
        let current = self
            .read(kind, value)
            .await?
            .ok_or(ReservationError::NotFound)?;
        if current.data.authority != authority {
            return Err(ReservationError::NotHolder(current.data.authority));
        }
        Ok(current)
    }

    /// Releases `snapshot` only if the stored reservation is still that
    /// pending claim: the same record, claim time and state. A confirmation,
    /// or a release and a new claim, since the snapshot is [`Conflict`].
    ///
    /// [`Conflict`]: ReservationError::Conflict
    async fn release_unchanged(&self, snapshot: &Reservation) -> Result<(), ReservationError> {
        let current = self
            .held_by(snapshot.kind, &snapshot.value, &snapshot.authority)
            .await?;
        if current.data != *snapshot {
            return Err(ReservationError::Conflict);
        }
        let remove = Mutation::remove(
            Self::key(snapshot.kind, &snapshot.value)?,
            Some(KEYSPACE),
            Some(current.metadata.revision),
        );
        commit(self.storage.as_ref(), vec![remove]).await
    }

    /// Confirms the pending claims of `authority` whose record exists and
    /// releases the others, once they are older than `grace`.
    ///
    /// The grace period keeps a claim whose publication is still under way
    /// from being released; it must exceed the longest publication. The record
    /// is looked up again right before a release, which narrows the window of
    /// a publication that lands in between. A claim whose lookup or update
    /// fails is left alone for the next pass; the first such update error is
    /// returned after the pass.
    pub async fn reconcile(
        &self,
        authority: &str,
        grace: Duration,
        lookup: &dyn RecordLookup,
        now: i64,
    ) -> Result<ReconcileReport, ReservationError> {
        let mut report = ReconcileReport::default();
        let mut failure = None;
        let grace = i64::try_from(grace.as_secs()).unwrap_or(i64::MAX);
        for pending in self
            .list_by_authority(authority)
            .await?
            .into_iter()
            .filter(|r| r.state == ReservationState::Pending)
        {
            if now.saturating_sub(pending.claimed_at) < grace {
                report.waiting += 1;
                continue;
            }
            let exists = match lookup.exists(&pending).await {
                Ok(exists) => exists,
                Err(e) => {
                    tracing::warn!(
                        kind = pending.kind.tag(),
                        value = pending.value,
                        error = e,
                        "cannot tell whether the record of a pending reservation exists"
                    );
                    continue;
                }
            };
            let outcome = if exists {
                self.confirm(pending.kind, &pending.value, authority)
                    .await
                    .map(|_| report.confirmed += 1)
            } else if lookup.exists(&pending).await.unwrap_or(true) {
                // Published since the first look (or cannot tell): next pass.
                continue;
            } else {
                self.release_unchanged(&pending)
                    .await
                    .map(|_| report.released += 1)
            };
            match outcome {
                // Released or changed meanwhile: the next pass sees the new
                // state.
                Ok(()) | Err(ReservationError::NotFound | ReservationError::Conflict) => {}
                Err(e) => {
                    tracing::warn!(
                        kind = pending.kind.tag(),
                        value = pending.value,
                        error = %e,
                        "cannot reconcile a pending reservation"
                    );
                    failure.get_or_insert(e);
                }
            }
        }
        match failure {
            Some(e) => Err(e),
            None => Ok(report),
        }
    }
}

/// A committed transaction, or the reason it was not.
async fn commit(
    storage: &dyn StorageApi,
    mutations: Vec<Mutation>,
) -> Result<(), ReservationError> {
    require_no_conflict(storage.transaction(mutations).await, || {
        ReservationError::Conflict
    })
    .map(|_| ())
}

fn now() -> i64 {
    Metadata::new().created_at
}

#[async_trait]
impl ReservationBackend for ReservationStore {
    async fn claim(&self, claim: &Claim) -> Result<Reservation, ReservationError> {
        if let Some(held) = self.read(claim.kind, &claim.value).await? {
            return if held.data.authority == claim.authority
                && held.data.reference == claim.reference
            {
                Ok(held.data)
            } else {
                Err(ReservationError::Held(Box::new(held.data)))
            };
        }
        let reservation = Reservation {
            kind: claim.kind,
            value: claim.value.clone(),
            authority: claim.authority.clone(),
            reference: claim.reference.clone(),
            state: ReservationState::Pending,
            renamed_from: None,
            claimed_at: now(),
        };
        let key = Self::key(claim.kind, &claim.value)?;
        let create =
            Mutation::create_if_absent(key, &reservation, Metadata::new(), Some(KEYSPACE))?;
        match commit(self.storage.as_ref(), vec![create]).await {
            Ok(()) => Ok(reservation),
            // Another claim committed first: report its holder.
            Err(ReservationError::Conflict) => match self.read(claim.kind, &claim.value).await? {
                Some(held)
                    if held.data.authority == claim.authority
                        && held.data.reference == claim.reference =>
                {
                    Ok(held.data)
                }
                Some(held) => Err(ReservationError::Held(Box::new(held.data))),
                None => Err(ReservationError::Conflict),
            },
            Err(e) => Err(e),
        }
    }

    async fn get(
        &self,
        kind: ReservationKind,
        value: &str,
    ) -> Result<Option<Reservation>, ReservationError> {
        Ok(self.read(kind, value).await?.map(|e| e.data))
    }

    async fn confirm(
        &self,
        kind: ReservationKind,
        value: &str,
        authority: &str,
    ) -> Result<Reservation, ReservationError> {
        let current = self.held_by(kind, value, authority).await?;
        if current.data.state == ReservationState::Confirmed {
            return Ok(current.data);
        }
        let confirmed = Reservation {
            state: ReservationState::Confirmed,
            renamed_from: None,
            ..current.data.clone()
        };
        let mut mutations = vec![Mutation::set(
            Self::key(kind, value)?,
            &confirmed,
            current.metadata.new_revision(),
            Some(KEYSPACE),
            Some(current.metadata.revision),
        )?];
        if let Some(old) = &current.data.renamed_from {
            // The old name goes with the confirmation, unless it is no longer
            // this record's: then there is nothing of ours to release.
            if let Some(held) = self.read(kind, old).await?
                && held.data.authority == authority
                && held.data.reference == current.data.reference
            {
                mutations.push(Mutation::remove(
                    Self::key(kind, old)?,
                    Some(KEYSPACE),
                    Some(held.metadata.revision),
                ));
            }
        }
        commit(self.storage.as_ref(), mutations).await?;
        Ok(confirmed)
    }

    async fn release(
        &self,
        kind: ReservationKind,
        value: &str,
        authority: &str,
    ) -> Result<(), ReservationError> {
        let current = self.held_by(kind, value, authority).await?;
        let remove = Mutation::remove(
            Self::key(kind, value)?,
            Some(KEYSPACE),
            Some(current.metadata.revision),
        );
        commit(self.storage.as_ref(), vec![remove]).await
    }

    async fn rename(
        &self,
        kind: ReservationKind,
        from: &str,
        to: &str,
        authority: &str,
    ) -> Result<Reservation, ReservationError> {
        let current = self.held_by(kind, from, authority).await?;
        if current.data.renamed_from.is_some() {
            return Err(ReservationError::RenamePending);
        }
        let (from_key, to_key) = (Self::key(kind, from)?, Self::key(kind, to)?);
        if from_key == to_key {
            // Only the spelling changes.
            let renamed = Reservation {
                value: to.to_string(),
                ..current.data
            };
            let set = Mutation::set(
                from_key,
                &renamed,
                current.metadata.new_revision(),
                Some(KEYSPACE),
                Some(current.metadata.revision),
            )?;
            commit(self.storage.as_ref(), vec![set]).await?;
            return Ok(renamed);
        }
        let replaces = Some(current.data.value.clone());
        if let Some(held) = self.read(kind, to).await? {
            return if held.data.authority == authority && held.data.renamed_from == replaces {
                Ok(held.data)
            } else {
                Err(ReservationError::Held(Box::new(held.data)))
            };
        }
        // The new name is a fresh pending claim with a full grace period. The
        // old name stays held until the new one is confirmed.
        let renamed = Reservation {
            value: to.to_string(),
            state: ReservationState::Pending,
            renamed_from: replaces.clone(),
            claimed_at: now(),
            ..current.data
        };
        let create = Mutation::create_if_absent(to_key, &renamed, Metadata::new(), Some(KEYSPACE))?;
        match commit(self.storage.as_ref(), vec![create]).await {
            Ok(()) => Ok(renamed),
            // A concurrent claim took the new name.
            Err(ReservationError::Conflict) => match self.read(kind, to).await? {
                Some(held)
                    if held.data.authority == authority && held.data.renamed_from == replaces =>
                {
                    Ok(held.data)
                }
                Some(held) => Err(ReservationError::Held(Box::new(held.data))),
                None => Err(ReservationError::Conflict),
            },
            Err(e) => Err(e),
        }
    }

    async fn list_by_authority(
        &self,
        authority: &str,
    ) -> Result<Vec<Reservation>, ReservationError> {
        let mut found = Vec::new();
        for (_, envelope) in self.storage.prefix(b"", Some(KEYSPACE)).await? {
            // One undecodable entry (corrupt or of a newer schema) must not
            // hide the others.
            let reservation = match envelope.try_deserialize::<Reservation>() {
                Ok(decoded) => decoded.data,
                Err(e) => {
                    tracing::warn!(error = %e, "skipping an undecodable reservation");
                    continue;
                }
            };
            if reservation.authority == authority {
                found.push(reservation);
            }
        }
        Ok(found)
    }
}

#[cfg(test)]
mod tests;
