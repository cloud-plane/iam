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
//! Helpers shared by `keystone-manage` subcommands that connect directly to
//! the database, bypassing the running service.

use std::io;
use std::path::Path;

use clap::ValueEnum;
use color_eyre::eyre::{WrapErr, eyre};
use comfy_table::{ContentArrangement, Table, presets::UTF8_FULL};
use eyre::Result;
use reqwest::Client;
use reqwest::header::{HeaderMap, HeaderValue};
use sea_orm::ConnectOptions;
use sea_orm::Database;
use sea_orm::DatabaseConnection;
use secrecy::ExposeSecret;
use serde::Serialize;
use serde::de::DeserializeOwned;
use spiffe_rustls::{authorizer, mtls_client};
use tracing_subscriber::{
    filter::{LevelFilter, Targets},
    prelude::*,
};

use openstack_keystone_api_types::v4::operator_approval::APPROVAL_HEADER;
use openstack_keystone_config::Config;
use openstack_keystone_distributed_storage::spiffe_wait::SpiffeIdSvidPicker;

mod approval;

pub use approval::Intent;

/// Base URL used by [`build_admin_client`]'s Unix-socket-backed client.
pub const ADMIN_BASE_URL: &str = "https://localhost";

/// Install a stderr-writing tracing subscriber at the verbosity implied by
/// `-v` repeats.
///
/// Reports (rather than silently ignoring, or panicking on) a failed
/// install, which happens if a global subscriber is already set — e.g. when
/// a subcommand's tests run in the same process as another's.
pub fn setup_logging(verbose: u8) {
    let filter = Targets::new().with_default(match verbose {
        0 => LevelFilter::WARN,
        1 => LevelFilter::INFO,
        2 => LevelFilter::DEBUG,
        _ => LevelFilter::TRACE,
    });

    let log_layer = tracing_subscriber::fmt::layer()
        .with_writer(io::stderr)
        .with_filter(filter);

    if tracing_subscriber::registry()
        .with(log_layer)
        .try_init()
        .is_err()
    {
        eprintln!(
            "warning: a global tracing subscriber was already installed; logging from this \
             command may be incomplete"
        );
    }
}

/// Connect directly to the configured database.
pub async fn connect_db(config: &Config) -> Result<DatabaseConnection> {
    let secret = config.database.get_connection();
    let conn_url = secret.expose_secret().to_string();

    let opt = ConnectOptions::new(conn_url).sqlx_logging(false).to_owned();

    Database::connect(opt)
        .await
        .wrap_err("Database connection failed")
}

/// Build the SPIFFE `X509Source` presented to the admin interface.
///
/// A pod may hold several SVIDs (e.g. the raft storage node identity next to
/// the admin one). A bare `X509Source` presents whichever the Workload API
/// returns first, which may not be `admin_svid` and then every request is
/// rejected with 401. When `admin_svid` is configured the source is pinned to
/// it; otherwise (dev environments) the default SVID is used.
pub(crate) async fn admin_x509_source(admin_svid: Option<&str>) -> Result<spiffe::X509Source> {
    match admin_svid {
        Some(id) => spiffe::X509SourceBuilder::new()
            .picker(SpiffeIdSvidPicker::new(id))
            .build()
            .await
            .wrap_err_with(|| format!("no SVID matching admin_svid `{id}` available")),
        None => Ok(spiffe::X509Source::new().await?),
    }
}

/// Build a `reqwest` client that talks to the admin API over the
/// SPIFFE-mTLS Unix socket configured in `[interface_admin]`.
///
/// When `[operator_approval]` is enabled this asks the operator to approve
/// `intent` first, and the returned client carries the approval.
///
/// The returned client should be pointed at [`ADMIN_BASE_URL`].
pub async fn build_admin_client(config: &Config, intent: Intent) -> Result<Client> {
    let admin_if = config.interface_admin.as_ref().ok_or_else(|| {
        eyre!("admin interface not configured; this command requires [interface_admin]")
    })?;
    let socket = admin_if.listener.socket_path.clone();

    let source = admin_x509_source(admin_if.admin_svid.as_deref()).await?;

    let client = uds_client(&socket, &source, None)?;
    if !config.operator_approval.enabled {
        return Ok(client);
    }
    let approval = approval::obtain_interactive(&client, ADMIN_BASE_URL, &intent).await?;
    eprintln!("Approved by operator {}.", approval.operator);
    uds_client(&socket, &source, Some(&approval.approval_id))
}

/// Build the mTLS client of the admin socket.
fn uds_client(
    socket: &Path,
    source: &spiffe::X509Source,
    approval_id: Option<&str>,
) -> Result<Client> {
    // Build mTLS ClientConfig with SPIFFE SVID
    let client_config = mtls_client(source.clone(), authorizer::any())
        .crypto_provider(std::sync::Arc::new(
            openstack_keystone_tls_provider::provider(),
        ))
        .build()
        .wrap_err("Building SPIFFE mTLS client config failed")?;

    let mut headers = HeaderMap::new();
    if let Some(approval_id) = approval_id {
        let mut value = HeaderValue::from_str(approval_id).wrap_err("invalid approval ID")?;
        value.set_sensitive(true);
        headers.insert(APPROVAL_HEADER, value);
    }

    // Create reqwest client with UDS + SPIFFE mTLS
    Client::builder()
        .unix_socket(socket)
        .tls_backend_preconfigured(client_config)
        .default_headers(headers)
        .build()
        .wrap_err("Building reqwest client failed")
}

/// Read and parse a JSON file into `T`.
pub async fn read_json_file<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let contents = tokio::fs::read_to_string(path)
        .await
        .wrap_err_with(|| format!("failed to read {}", path.display()))?;
    serde_json::from_str(&contents)
        .wrap_err_with(|| format!("failed to parse {} as JSON", path.display()))
}

/// Build a `comfy_table::Table` with the project's default styling.
fn new_table() -> Table {
    let mut table = Table::new();
    table
        .load_style(UTF8_FULL.with_rounded_corners())
        .set_content_arrangement(ContentArrangement::Dynamic);
    table
}

/// Print a collection of resources as a table, one row per resource and one
/// column per attribute.
fn print_list_table(headers: Vec<&str>, rows: Vec<Vec<String>>) {
    let mut table = new_table();
    table.set_header(headers);
    for row in rows {
        table.add_row(row);
    }
    println!("{table}");
}

/// A resource that can be rendered as a table row.
///
/// Implementing this once per resource keeps the column set and order
/// identical between `list` (one row per resource) and `show`/`create`/
/// `update` (one `Attribute`/`Value` row per column).
pub trait TableRow {
    /// Column headers.
    fn headers() -> &'static [&'static str];

    /// Cell values, in the same order as [`TableRow::headers`].
    fn row(&self) -> Vec<String>;

    /// Attribute/value pairs shown by [`print_single`].
    ///
    /// Defaults to the list columns. Override when the single-resource view
    /// carries more than the list does (e.g. nested fields that would not
    /// fit a table cell).
    fn details(&self) -> Vec<(&'static str, String)> {
        Self::headers().iter().copied().zip(self.row()).collect()
    }
}

/// Print resources as a table using their [`TableRow`] implementation.
pub fn print_list<T: TableRow>(items: &[T]) {
    print_list_table(T::headers().to_vec(), items.iter().map(T::row).collect());
}

/// Print a single resource as an `Attribute`/`Value` table using its
/// [`TableRow`] implementation.
pub fn print_single<T: TableRow>(item: &T) {
    let mut table = new_table();
    table.set_header(vec!["Attribute", "Value"]);
    for (attribute, value) in item.details() {
        table.add_row(vec![attribute.to_string(), value]);
    }
    println!("{table}");
}

/// Output format of commands that can print either a table or the raw API
/// response.
#[derive(Clone, Copy, Debug, Default, ValueEnum)]
pub enum OutputFormat {
    /// Human readable table or message.
    #[default]
    Text,
    /// The API response as pretty-printed JSON.
    Json,
}

/// Print a value as pretty-printed JSON.
pub fn print_json<T: Serialize + ?Sized>(value: &T) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

/// Plain `reqwest` client for unit tests. reqwest has no built-in rustls
/// provider, so one is installed first.
#[cfg(test)]
pub(crate) mod scoped;

#[cfg(test)]
pub(crate) fn test_client() -> reqwest::Client {
    openstack_keystone_tls_provider::install_default();
    reqwest::Client::new()
}
