//! Same hot-path microbenchmark as pybench/app.py.
//!   /noop      framework floor
//!   /verify    + ES256 JWS verify + claims parse
//!   /validate  + 2 async DB reads + token body build
use std::{sync::Arc, time::{SystemTime, UNIX_EPOCH}};

use axum::{extract::State, http::StatusCode, routing::get, Json, Router};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ring::{rand::SystemRandom, signature::{self, EcdsaKeyPair, KeyPair, UnparsedPublicKey}};
use serde_json::{json, Value};
use sqlx::{postgres::PgPoolOptions, PgPool, Row};

struct AppState {
    pool: PgPool,
    token: String,
    pubkey: Vec<u8>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn make_token(key: &EcdsaKeyPair, rng: &SystemRandom) -> String {
    let head = B64.encode(json!({"alg": "ES256"}).to_string());
    let body = B64.encode(
        json!({"sub": "u1", "exp": now() + 3600, "scope": {"project": "p1"}}).to_string(),
    );
    let signing_input = format!("{head}.{body}");
    let sig = key.sign(rng, signing_input.as_bytes()).unwrap();
    format!("{signing_input}.{}", B64.encode(sig.as_ref()))
}

fn verify(st: &AppState) -> Result<Value, ()> {
    let mut parts = st.token.split('.');
    let (head, body, sig) = (parts.next().ok_or(())?, parts.next().ok_or(())?, parts.next().ok_or(())?);
    let raw = B64.decode(sig).map_err(|_| ())?;
    let msg = format!("{head}.{body}");
    UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, &st.pubkey)
        .verify(msg.as_bytes(), &raw)
        .map_err(|_| ())?;
    let claims: Value = serde_json::from_slice(&B64.decode(body).map_err(|_| ())?).map_err(|_| ())?;
    if claims["exp"].as_u64().ok_or(())? < now() {
        return Err(());
    }
    Ok(claims)
}

async fn noop() -> Json<Value> {
    Json(json!({"ok": true}))
}

async fn verify_ep(State(st): State<Arc<AppState>>) -> Result<Json<Value>, StatusCode> {
    verify(&st).map(Json).map_err(|_| StatusCode::UNAUTHORIZED)
}

async fn validate_ep(State(st): State<Arc<AppState>>) -> Result<Json<Value>, StatusCode> {
    let claims = verify(&st).map_err(|_| StatusCode::UNAUTHORIZED)?;
    let sub = claims["sub"].as_str().unwrap_or_default().to_string();
    let user = sqlx::query("SELECT id, name, enabled FROM users WHERE id=$1")
        .bind(&sub)
        .fetch_optional(&st.pool)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let roles = sqlx::query("SELECT role FROM assignments WHERE user_id=$1")
        .bind(&sub)
        .fetch_all(&st.pool)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let user = user.filter(|u| u.get::<bool, _>("enabled")).ok_or(StatusCode::UNAUTHORIZED)?;
    Ok(Json(json!({
        "user": {"id": user.get::<String, _>("id"), "name": user.get::<String, _>("name")},
        "roles": roles.iter().map(|r| r.get::<String, _>("role")).collect::<Vec<_>>(),
        "scope": claims["scope"],
        "exp": claims["exp"],
    })))
}

#[tokio::main]
async fn main() {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let token = make_token(&key, &rng);

    let pool = PgPoolOptions::new()
        .min_connections(4)
        .max_connections(std::env::var("DB_POOL").ok().and_then(|v| v.parse().ok()).unwrap_or(10))
        .connect(&std::env::var("DB_DSN").unwrap())
        .await
        .unwrap();
    for q in [
        "CREATE TABLE IF NOT EXISTS users (id text primary key, name text, enabled bool)",
        "CREATE TABLE IF NOT EXISTS assignments (user_id text, role text)",
        "INSERT INTO users VALUES ('u1','alice',true) ON CONFLICT DO NOTHING",
    ] {
        sqlx::query(q).execute(&pool).await.unwrap();
    }
    if sqlx::query("SELECT 1 FROM assignments LIMIT 1").fetch_optional(&pool).await.unwrap().is_none() {
        sqlx::query("INSERT INTO assignments VALUES ('u1','member'),('u1','reader')")
            .execute(&pool).await.unwrap();
    }

    let st = Arc::new(AppState { pool, token, pubkey: key.public_key().as_ref().to_vec() });
    let app = Router::new()
        .route("/noop", get(noop))
        .route("/verify", get(verify_ep))
        .route("/validate", get(validate_ep))
        .with_state(st);
    let l = tokio::net::TcpListener::bind("0.0.0.0:8000").await.unwrap();
    axum::serve(l, app).await.unwrap();
}
